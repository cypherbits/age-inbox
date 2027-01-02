use axum::extract::rejection::PathRejection;
use axum::extract::Path;
use axum::extract::State;
use axum::Json;

use age_inbox::config::VaultMode;
use age_inbox::metadata::decrypt_metadata_file;
use age_inbox::paths::is_valid_name;
use age_inbox::storage::{ciphertext_size, list_payloads, resolve_payload, resolve_sidecar};

use super::error::{ApiError, V1Error};
use super::response::basename_from_metadata;
use super::state::{AppState, SessionFailure};
use super::types::{FileEntry, ListedFile, ListedFileV2, RawListedFile, RawListedFileV2};
use super::util::{load_vault, map_path_rejection, run_blocking};

pub fn session_failure_to_error(failure: SessionFailure, legacy_delete: bool) -> ApiError {
    match failure {
        SessionFailure::Locked => {
            if legacy_delete {
                ApiError::vault_locked(axum::http::StatusCode::FORBIDDEN)
            } else {
                ApiError::vault_locked(axum::http::StatusCode::UNAUTHORIZED)
            }
        }
        SessionFailure::Expired => {
            if legacy_delete {
                ApiError::vault_locked(axum::http::StatusCode::FORBIDDEN)
            } else {
                ApiError::vault_unlock_expired(axum::http::StatusCode::UNAUTHORIZED)
            }
        }
    }
}

async fn list_service(
    state: &AppState,
    name: &str,
    legacy: bool,
) -> Result<Vec<FileEntry>, ApiError> {
    if !is_valid_name(name) {
        return Err(ApiError::invalid_name());
    }
    let handle = load_vault(state, name).await?;
    if handle.config.mode != VaultMode::Server {
        return Err(ApiError::vault_mode_not_allowed());
    }
    if !handle.config.permissions.allow_list {
        return Err(ApiError::permission_denied());
    }
    let expose_metadata = legacy || handle.config.permissions.allow_metadata;
    let identity = state
        .unlocked_identity(name)
        .await
        .map_err(|failure| session_failure_to_error(failure, false))?;
    let vault_dir = handle.dir;
    let vault_name = name.to_string();
    run_blocking(move || {
        let payloads = list_payloads(&vault_dir).map_err(ApiError::from)?;
        let mut entries = Vec::with_capacity(payloads.len());
        for relative_path in payloads {
            let payload = match resolve_payload(&vault_dir, &relative_path) {
                Ok(path) => path,
                Err(
                    error @ (age_inbox::InboxError::FileNotFound
                    | age_inbox::InboxError::InvalidSubpath
                    | age_inbox::InboxError::InvalidPayloadPath),
                ) => {
                    tracing::warn!(vault = %vault_name, file = %relative_path, error = %error, "Legacy non-portable or invalid path skipped in list");
                    continue;
                }
                Err(error) => return Err(ApiError::from(error)),
            };
            let sidecar = match resolve_sidecar(&vault_dir, &payload) {
                Ok(Some(path)) => path,
                Ok(None) => {
                    tracing::warn!(vault = %vault_name, file = %relative_path, "Metadata sidecar missing; skipping");
                    continue;
                }
                Err(error @ age_inbox::InboxError::InvalidSubpath) => {
                    tracing::warn!(vault = %vault_name, file = %relative_path, error = %error, "Invalid metadata sidecar path; skipping");
                    continue;
                }
                Err(error) => return Err(ApiError::from(error)),
            };
            let (filename, origin) = if expose_metadata {
                match decrypt_metadata_file(&identity, &sidecar) {
                    Ok(metadata) => (
                        metadata
                            .filename
                            .as_deref()
                            .and_then(basename_from_metadata),
                        metadata.origin,
                    ),
                    Err(error) => {
                        tracing::warn!(vault = %vault_name, file = %relative_path, error = %error, "Metadata unavailable; skipping");
                        continue;
                    }
                }
            } else {
                (None, None)
            };
            let size = ciphertext_size(&payload).map_err(ApiError::from)?;
            entries.push(FileEntry {
                path: relative_path,
                filename,
                origin,
                ciphertext_size: size,
            });
        }
        Ok(entries)
    })
    .await
}

pub async fn list_v1(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Result<Json<Vec<ListedFile>>, V1Error> {
    let entries = list_service(&state, &name, true).await.map_err(V1Error)?;
    Ok(Json(
        entries
            .into_iter()
            .map(|entry| ListedFile {
                path: entry.path,
                filename: entry.filename,
                origin: entry.origin,
                size: entry.ciphertext_size,
            })
            .collect(),
    ))
}

pub async fn list_v2(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<Vec<ListedFileV2>>, ApiError> {
    let Path(name) = path.map_err(map_path_rejection)?;
    // v2 never leaks original metadata when allow_metadata is disabled.
    let entries = list_service(&state, &name, false).await?;
    Ok(Json(
        entries
            .into_iter()
            .map(|entry| ListedFileV2 {
                path: entry.path,
                filename: entry.filename,
                origin: entry.origin,
                ciphertext_size: entry.ciphertext_size,
            })
            .collect(),
    ))
}

async fn raw_list_service(state: &AppState, name: &str) -> Result<Vec<FileEntry>, ApiError> {
    if !is_valid_name(name) {
        return Err(ApiError::invalid_name());
    }
    let handle = load_vault(state, name).await?;
    if !handle.config.permissions.allow_list {
        return Err(ApiError::permission_denied());
    }
    let vault_dir = handle.dir;
    let vault_name = name.to_string();
    run_blocking(move || {
        let payloads = list_payloads(&vault_dir).map_err(ApiError::from)?;
        let mut entries = Vec::with_capacity(payloads.len());
        for relative_path in payloads {
            let payload = match resolve_payload(&vault_dir, &relative_path) {
                Ok(path) => path,
                Err(
                    error @ (age_inbox::InboxError::FileNotFound
                    | age_inbox::InboxError::InvalidSubpath
                    | age_inbox::InboxError::InvalidPayloadPath),
                ) => {
                    tracing::warn!(vault = %vault_name, file = %relative_path, error = %error, "Legacy non-portable or invalid path skipped in raw list");
                    continue;
                }
                Err(error) => return Err(ApiError::from(error)),
            };
            match resolve_sidecar(&vault_dir, &payload) {
                Ok(Some(_)) => {}
                Ok(None) => {
                    tracing::warn!(vault = %vault_name, file = %relative_path, "Metadata sidecar missing; skipping raw list entry");
                    continue;
                }
                Err(error @ age_inbox::InboxError::InvalidSubpath) => {
                    tracing::warn!(vault = %vault_name, file = %relative_path, error = %error, "Invalid metadata sidecar path; skipping raw list entry");
                    continue;
                }
                Err(error) => return Err(ApiError::from(error)),
            }
            let size = ciphertext_size(&payload).map_err(ApiError::from)?;
            entries.push(FileEntry {
                path: relative_path,
                filename: None,
                origin: None,
                ciphertext_size: size,
            });
        }
        Ok(entries)
    })
    .await
}

pub async fn raw_list_v1(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Result<Json<Vec<RawListedFile>>, V1Error> {
    let entries = raw_list_service(&state, &name).await.map_err(V1Error)?;
    Ok(Json(
        entries
            .into_iter()
            .map(|entry| RawListedFile {
                path: entry.path,
                size: entry.ciphertext_size,
            })
            .collect(),
    ))
}

pub async fn raw_list_v2(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<Vec<RawListedFileV2>>, ApiError> {
    let Path(name) = path.map_err(map_path_rejection)?;
    let entries = raw_list_service(&state, &name).await?;
    Ok(Json(
        entries
            .into_iter()
            .map(|entry| RawListedFileV2 {
                path: entry.path,
                ciphertext_size: entry.ciphertext_size,
            })
            .collect(),
    ))
}
