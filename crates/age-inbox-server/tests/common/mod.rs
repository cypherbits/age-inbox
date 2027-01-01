#![allow(dead_code)]

use age_inbox_server::api::{router, AppState};
use std::time::Duration;

/// Bootstraps an in-memory test server and isolated vault directory.
pub async fn setup_app() -> (String, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::new(dir.path().to_path_buf());
    serve_app(state, dir).await
}

/// Bootstraps a server with a caller-provided state and vault directory.
pub async fn serve_app(state: AppState, dir: tempfile::TempDir) -> (String, tempfile::TempDir) {
    serve_router(router(state), dir).await
}

pub async fn serve_router(
    app: axum::Router,
    dir: tempfile::TempDir,
) -> (String, tempfile::TempDir) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    (format!("http://{}", addr), dir)
}

/// Bootstraps with a custom body limit while keeping the same base directory.
pub async fn setup_app_with_body_limit(max_body_size: usize) -> (String, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::new(dir.path().to_path_buf());
    let app = age_inbox_server::api::router_with_max_body_size(state, max_body_size);
    serve_router(app, dir).await
}

/// Creates a vault with default password for tests.
pub async fn create_vault(client: &reqwest::Client, base_url: &str, allow_subfolders: bool) {
    create_vault_with_permissions(
        client,
        base_url,
        serde_json::json!({
            "allow_subfolders": allow_subfolders,
        }),
    )
    .await;
}

/// Creates a vault with explicit permissions payload for tests.
pub async fn create_vault_with_permissions(
    client: &reqwest::Client,
    base_url: &str,
    permissions: serde_json::Value,
) {
    let response = client
        .post(format!("{}/inbox", base_url))
        .json(&serde_json::json!({
            "name": "testvault",
            "password": "mypassword",
            "permissions": permissions
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
}

/// Unlocks the default test vault.
pub async fn unlock_vault(client: &reqwest::Client, base_url: &str, password: &str) {
    let response = client
        .post(format!("{}/inbox/testvault/unlock", base_url))
        .json(&serde_json::json!({ "password": password }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
}

/// Locks the default test vault.
pub async fn lock_vault(client: &reqwest::Client, base_url: &str) {
    let response = client
        .post(format!("{}/inbox/testvault/lock", base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
}
