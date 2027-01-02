use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use age_inbox::config::VaultMode;
use age_inbox::paths::{is_valid_name, is_valid_subpath};
use age_inbox::storage::delete_payload;

use super::error::{ApiError, V1Error};
use super::list::session_failure_to_error;
use super::state::AppState;
use super::types::FileQuery;
use super::util::{load_vault, map_path_rejection, required_query_path, run_blocking};

async fn delete_owned_service(
    state: &AppState,
    name: &str,
    relative_path: &str,
    legacy: bool,
) -> Result<(), ApiError> {
    if !is_valid_name(name) || !is_valid_subpath(relative_path) {
        return Err(ApiError::invalid_path("Invalid name or path"));
    }
    let handle = load_vault(state, name).await?;
    if handle.config.mode != VaultMode::Server {
        return Err(ApiError::vault_mode_not_allowed());
    }
    if !handle.config.permissions.allow_delete {
        return Err(ApiError::permission_denied());
    }
    // Every operation, including delete, uses the same expiry-aware session
    // check. Legacy delete keeps its 403 status for locked vaults.
    state
        .unlocked_identity(name)
        .await
        .map_err(|failure| session_failure_to_error(failure, legacy))?;
    let vault_dir = handle.dir;
    let relative = relative_path.to_string();
    run_blocking(move || delete_payload(&vault_dir, &relative).map_err(ApiError::from)).await?;
    Ok(())
}

async fn delete_raw_service(
    state: &AppState,
    name: &str,
    relative_path: &str,
) -> Result<(), ApiError> {
    if !is_valid_name(name) || !is_valid_subpath(relative_path) {
        return Err(ApiError::invalid_path("Invalid name or path"));
    }
    let handle = load_vault(state, name).await?;
    if !handle.config.permissions.allow_delete {
        return Err(ApiError::permission_denied());
    }
    let vault_dir = handle.dir;
    let relative = relative_path.to_string();
    run_blocking(move || delete_payload(&vault_dir, &relative).map_err(ApiError::from)).await?;
    Ok(())
}

pub async fn delete_v1(
    State(state): State<AppState>,
    Path((name, path)): Path<(String, String)>,
) -> Result<StatusCode, V1Error> {
    delete_owned_service(&state, &name, &path, true)
        .await
        .map_err(V1Error)?;
    Ok(StatusCode::OK)
}

pub async fn delete_raw_v1(
    State(state): State<AppState>,
    Path((name, path)): Path<(String, String)>,
) -> Result<StatusCode, V1Error> {
    delete_raw_service(&state, &name, &path)
        .await
        .map_err(V1Error)?;
    Ok(StatusCode::OK)
}

pub async fn delete_v2(
    State(state): State<AppState>,
    vault_path: Result<Path<String>, PathRejection>,
    query: Result<Query<FileQuery>, QueryRejection>,
) -> Response {
    let Path(name) = match vault_path {
        Ok(path) => path,
        Err(rejection) => return map_path_rejection(rejection).into_response(),
    };
    let path = match extract_path(query) {
        Ok(path) => path,
        Err(error) => return error.into_response(),
    };
    match delete_owned_service(&state, &name, &path, false).await {
        Ok(()) => StatusCode::OK.into_response(),
        Err(error) => error.into_response(),
    }
}

pub async fn delete_raw_v2(
    State(state): State<AppState>,
    vault_path: Result<Path<String>, PathRejection>,
    query: Result<Query<FileQuery>, QueryRejection>,
) -> Response {
    let Path(name) = match vault_path {
        Ok(path) => path,
        Err(rejection) => return map_path_rejection(rejection).into_response(),
    };
    let path = match extract_path(query) {
        Ok(path) => path,
        Err(error) => return error.into_response(),
    };
    match delete_raw_service(&state, &name, &path).await {
        Ok(()) => StatusCode::OK.into_response(),
        Err(error) => error.into_response(),
    }
}

fn extract_path(query: Result<Query<FileQuery>, QueryRejection>) -> Result<String, ApiError> {
    let query = query.map_err(|rejection| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_query",
            rejection.body_text(),
        )
    })?;
    required_query_path(query.0.path)
}
