use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;

use age_inbox::config::VaultMode;
use age_inbox::metadata::{decrypt_metadata_file, FileMetadata as CoreMetadata};
use age_inbox::paths::is_valid_name;
use age_inbox::storage::{ciphertext_size, resolve_payload, resolve_sidecar};

use super::error::{ApiError, V1Error};
use super::list::session_failure_to_error;
use super::state::AppState;
use super::types::{FileMetadata, MetadataResV2};
use super::util::{load_vault, map_path_rejection, run_blocking};

async fn metadata_service(
    state: &AppState,
    name: &str,
    relative_path: &str,
) -> Result<(CoreMetadata, u64), ApiError> {
    if !is_valid_name(name) {
        return Err(ApiError::invalid_name());
    }
    let handle = load_vault(state, name).await?;
    if handle.config.mode != VaultMode::Server {
        return Err(ApiError::vault_mode_not_allowed());
    }
    if !handle.config.permissions.allow_metadata {
        return Err(ApiError::permission_denied());
    }
    let identity = state
        .unlocked_identity(name)
        .await
        .map_err(|failure| session_failure_to_error(failure, false))?;
    let vault_dir = handle.dir;
    let relative = relative_path.to_string();
    run_blocking(move || {
        let payload = resolve_payload(&vault_dir, &relative).map_err(ApiError::from)?;
        let sidecar = resolve_sidecar(&vault_dir, &payload)
            .map_err(ApiError::from)?
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::NOT_FOUND,
                    "metadata_not_found",
                    "Metadata not found",
                )
            })?;
        let metadata = decrypt_metadata_file(&identity, &sidecar).map_err(ApiError::from)?;
        let encrypted_size = ciphertext_size(&payload).map_err(ApiError::from)?;
        Ok((metadata, encrypted_size))
    })
    .await
}

pub async fn metadata_v1(
    State(state): State<AppState>,
    Path((name, path)): Path<(String, String)>,
) -> Result<Json<FileMetadata>, V1Error> {
    let (metadata, encrypted_size) = metadata_service(&state, &name, &path)
        .await
        .map_err(V1Error)?;
    let mut legacy = FileMetadata::from(metadata);
    // Legacy response overwrites the sidecar plaintext size with ciphertext size.
    legacy.filesize = Some(encrypted_size);
    Ok(Json(legacy))
}

pub async fn metadata_v2(
    State(state): State<AppState>,
    vault_path: Result<Path<String>, PathRejection>,
    query: Result<
        axum::extract::Query<super::types::FileQuery>,
        axum::extract::rejection::QueryRejection,
    >,
) -> Result<Json<MetadataResV2>, ApiError> {
    let Path(name) = vault_path.map_err(map_path_rejection)?;
    let query = query.map_err(|rejection| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_query",
            rejection.body_text(),
        )
    })?;
    let path = super::util::required_query_path(query.0.path)?;
    let (metadata, encrypted_size) = metadata_service(&state, &name, &path).await?;
    Ok(Json(MetadataResV2 {
        filename: metadata.filename,
        origin: metadata.origin,
        plaintext_size: metadata.filesize,
        ciphertext_size: encrypted_size,
        extended: metadata.extended,
    }))
}
