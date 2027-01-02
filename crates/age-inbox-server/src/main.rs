use age_inbox_server::api::{self, AppState};
use clap::Parser;
use std::time::Duration;

fn build_method() -> &'static str {
    if cfg!(debug_assertions) {
        "debug profile"
    } else {
        "release profile"
    }
}

fn log_startup_header() {
    let exe_path = std::env::current_exe()
        .map(|path| path.display().to_string())
        .unwrap_or_else(|_| "unknown".to_string());

    tracing::info!("========================================");
    tracing::info!("Age Inbox startup");
    tracing::info!("Executable: {} ({})", env!("CARGO_BIN_NAME"), exe_path);
    tracing::info!(
        "System: {}/{}",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    tracing::info!("Compilation method: {}", build_method());
    tracing::info!("App version: {}", env!("CARGO_PKG_VERSION"));
    tracing::info!("========================================");
}

#[derive(Parser)]
#[command(version, about, long_about = None)]
struct Cli {
    /// Enable HTTPS using a self-signed or provided certificate
    #[arg(long)]
    https: bool,

    /// Host/IP to bind the HTTP(S) server
    #[arg(long, default_value = "0.0.0.0")]
    host: String,

    /// TCP port to bind the HTTP(S) server
    #[arg(long, default_value_t = 3000)]
    port: u16,

    /// Vault storage directory
    #[arg(long, default_value = "./vaults")]
    vaults_dir: std::path::PathBuf,
}

#[tokio::main]
async fn main() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
    log_startup_header();

    let cli = Cli::parse();
    let vaults_dir = cli.vaults_dir;
    tokio::fs::create_dir_all(&vaults_dir).await.unwrap();

    let max_concurrent_streams = match api::max_concurrent_streams_from_env() {
        Ok(limit) => limit,
        Err(error) => {
            eprintln!("Invalid server configuration: {error}");
            std::process::exit(2);
        }
    };
    let state = match AppState::with_stream_concurrency(vaults_dir, max_concurrent_streams) {
        Ok(state) => state,
        Err(error) => {
            eprintln!("Invalid server configuration: {error}");
            std::process::exit(2);
        }
    };
    // Expired identities are discarded in the background, not only when a
    // later request happens to touch the same vault.
    let _reaper = api::spawn_expiry_reaper(state.clone(), Duration::from_secs(60));
    let app = match api::try_router(state) {
        Ok(app) => app,
        Err(error) => {
            eprintln!("Invalid server configuration: {error}");
            std::process::exit(2);
        }
    };
    let addr = format!("{}:{}", cli.host, cli.port)
        .parse::<std::net::SocketAddr>()
        .unwrap();

    if cli.https {
        let cert_path = "cert.pem";
        let key_path = "key.pem";

        if !std::path::Path::new(cert_path).exists() || !std::path::Path::new(key_path).exists() {
            tracing::info!("Generating self-signed certificate for HTTPS...");
            let cert =
                rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()])
                    .unwrap();
            std::fs::write(cert_path, cert.cert.pem()).unwrap();
            std::fs::write(key_path, cert.signing_key.serialize_pem()).unwrap();
        }

        let config = axum_server::tls_rustls::RustlsConfig::from_pem_file(cert_path, key_path)
            .await
            .unwrap();

        tracing::info!("listening on https://{}", addr);
        axum_server::bind_rustls(addr, config)
            .serve(app.into_make_service())
            .await
            .unwrap();
    } else {
        tracing::info!("listening on http://{}", addr);
        let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
        axum::serve(listener, app).await.unwrap();
    }
}
