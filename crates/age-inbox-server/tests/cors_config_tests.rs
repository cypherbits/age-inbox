use age_inbox_server::api::{try_router, AppState};
use std::process::Command;

const CORS_VARS: [&str; 6] = [
    "CORS_ALLOWED_ORIGINS",
    "CORS_ALLOWED_METHODS",
    "CORS_ALLOWED_HEADERS",
    "CORS_EXPOSE_HEADERS",
    "CORS_ALLOW_CREDENTIALS",
    "CORS_MAX_AGE_SECS",
];

fn clear_cors_env() {
    for name in CORS_VARS {
        std::env::remove_var(name);
    }
}

#[test]
fn wildcard_cors_with_credentials_is_rejected_without_panicking() {
    clear_cors_env();
    std::env::set_var("CORS_ALLOWED_ORIGINS", "*");
    std::env::set_var("CORS_ALLOW_CREDENTIALS", "true");
    let config_dir = tempfile::tempdir().unwrap();
    let error = match try_router(AppState::new(config_dir.path().to_path_buf())) {
        Ok(_) => panic!("wildcard origin plus credentials must be rejected"),
        Err(error) => error,
    };
    assert!(error.contains("CORS_ALLOWED_ORIGINS=*"), "{error}");

    // Explicit origins are valid with credentials and must build a router.
    std::env::set_var("CORS_ALLOWED_ORIGINS", "http://localhost:4200");
    let config_dir = tempfile::tempdir().unwrap();
    let _router = try_router(AppState::new(config_dir.path().to_path_buf()))
        .expect("explicit origin with credentials is valid");
    clear_cors_env();

    // The real binary reports the configuration error cleanly instead of
    // aborting with a tower-http assertion panic.
    let binary = std::env::var("CARGO_BIN_EXE_age-inbox-server")
        .expect("binary path env var is set by cargo for integration tests");
    let vaults = tempfile::tempdir().unwrap();
    let output = Command::new(binary)
        .args([
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--vaults-dir",
            vaults.path().to_str().unwrap(),
        ])
        .env("CORS_ALLOWED_ORIGINS", "*")
        .env("CORS_ALLOW_CREDENTIALS", "true")
        .env_remove("CORS_ALLOWED_METHODS")
        .env_remove("CORS_ALLOWED_HEADERS")
        .env_remove("CORS_EXPOSE_HEADERS")
        .env_remove("CORS_MAX_AGE_SECS")
        .env_remove("RUST_LOG")
        .output()
        .expect("server process starts");
    assert!(!output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = format!("{stdout}\n{stderr}");
    assert!(
        combined.contains("Invalid server configuration"),
        "missing configuration error in output: {combined}"
    );
    assert!(
        !combined.to_ascii_lowercase().contains("panicked"),
        "server panicked instead of reporting an error: {combined}"
    );
    assert!(
        combined.contains("Age Inbox startup"),
        "default RUST_LOG should emit info startup logs: {combined}"
    );
}
