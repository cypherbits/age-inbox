use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::http::StatusCode;
use std::path::PathBuf;

use age_inbox::config::{read_vault_config_file, VaultConfig};
use age_inbox::paths::resolve_vault_dir;

use super::error::ApiError;
use super::state::AppState;

pub async fn run_blocking<T, F>(function: F) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, ApiError> + Send + 'static,
{
    tokio::task::spawn_blocking(function)
        .await
        .map_err(|error| ApiError::internal(format!("background task failed: {error}")))?
}

pub struct VaultHandle {
    pub dir: PathBuf,
    pub config: VaultConfig,
}

/// Resolves a vault directory and parses its configuration off the async
/// worker threads.
pub async fn load_vault(state: &AppState, name: &str) -> Result<VaultHandle, ApiError> {
    let vaults_dir = state.vaults_dir.clone();
    let name = name.to_string();
    run_blocking(move || {
        let dir = resolve_vault_dir(&vaults_dir, &name).map_err(ApiError::from)?;
        let config = read_vault_config_file(&dir).map_err(ApiError::from)?;
        Ok(VaultHandle { dir, config })
    })
    .await
}

/// Maps path extraction failures (for example invalid UTF-8 percent escapes)
/// to the structured v2 error envelope instead of Axum's plain-text rejection.
pub fn map_path_rejection(rejection: PathRejection) -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_path",
        rejection.body_text(),
    )
}

pub fn map_json_rejection(rejection: JsonRejection) -> ApiError {
    let status = rejection.status();
    let code = match status {
        StatusCode::UNSUPPORTED_MEDIA_TYPE => "unsupported_media_type",
        StatusCode::UNPROCESSABLE_ENTITY => "invalid_request",
        StatusCode::PAYLOAD_TOO_LARGE => "payload_too_large",
        _ => "invalid_json",
    };
    ApiError::new(status, code, rejection.body_text())
}

/// Rejects an empty path query parameter with the stable v2 error code.
pub fn required_query_path(path: Option<String>) -> Result<String, ApiError> {
    match path {
        Some(path) if !path.is_empty() => Ok(path),
        Some(_) => Err(ApiError::invalid_path(
            "Path query parameter cannot be empty",
        )),
        None => Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "missing_path",
            "Missing required 'path' query parameter",
        )),
    }
}
