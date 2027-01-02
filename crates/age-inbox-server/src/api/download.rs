use axum::body::{Body, Bytes};
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::stream;
use std::fs::File;
use std::io::{self, Write};
use tokio::sync::{mpsc, OwnedSemaphorePermit};

use age_inbox::config::VaultMode;
use age_inbox::content::DecryptedFile;
use age_inbox::metadata::decrypt_metadata_file;
use age_inbox::paths::is_valid_name;
use age_inbox::storage::{resolve_payload, resolve_sidecar};

use super::error::{ApiError, V1Error};
use super::http_range::{evaluate_range, RangeDecision};
use super::list::session_failure_to_error;
use super::response::{basename_from_metadata, content_disposition};
use super::state::AppState;
use super::types::FileQuery;
use super::util::{load_vault, map_path_rejection, required_query_path, run_blocking};

const DOWNLOAD_CHANNEL_CAPACITY: usize = 4;

struct ChannelWriter {
    sender: mpsc::Sender<Result<Vec<u8>, io::Error>>,
}

impl Write for ChannelWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        self.sender
            .blocking_send(Ok(buffer.to_vec()))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "download receiver closed"))?;
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn spawn_decrypted_body(
    mut decrypted: DecryptedFile<File>,
    range: RangeDecision,
    permit: OwnedSemaphorePermit,
) -> Body {
    let (sender, receiver) = mpsc::channel::<Result<Vec<u8>, io::Error>>(DOWNLOAD_CHANNEL_CAPACITY);
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let writer_sender = sender.clone();
        let mut writer = ChannelWriter {
            sender: writer_sender,
        };
        let result = match range {
            RangeDecision::Partial { start, end } => decrypted
                .read_exact_range(start, end, &mut writer)
                .map(|_| ()),
            _ => decrypted.copy_all(&mut writer).map(|_| ()),
        };
        drop(writer);
        if let Err(error) = result {
            if !matches!(&error, age_inbox::InboxError::Io(io_error) if io_error.kind() == io::ErrorKind::BrokenPipe)
            {
                let _ = sender.blocking_send(Err(io::Error::other(error.to_string())));
            }
        }
    });
    let body_stream = stream::unfold(receiver, |mut receiver| async move {
        receiver
            .recv()
            .await
            .map(|item| (item.map(Bytes::from), receiver))
    });
    Body::from_stream(body_stream)
}

fn display_filename(relative_path: &str) -> String {
    relative_path
        .rsplit('/')
        .next()
        .unwrap_or("file")
        .strip_suffix(".age")
        .unwrap_or("file")
        .to_string()
}

async fn download_service(
    state: &AppState,
    name: &str,
    relative_path: &str,
    headers: HeaderMap,
    legacy: bool,
) -> Result<Response, ApiError> {
    if !is_valid_name(name) {
        return Err(ApiError::invalid_name());
    }
    if relative_path.is_empty() {
        return Err(ApiError::invalid_path("Invalid name or path"));
    }
    let handle = load_vault(state, name).await?;
    if handle.config.mode != VaultMode::Server {
        return Err(ApiError::vault_mode_not_allowed());
    }
    if !handle.config.permissions.allow_download {
        return Err(ApiError::permission_denied());
    }
    // v2 never exposes decrypted original filenames when allow_metadata is off.
    let hide_metadata = !legacy && !handle.config.permissions.allow_metadata;
    let identity = state
        .unlocked_identity(name)
        .await
        .map_err(|failure| session_failure_to_error(failure, false))?;

    let wants_total = !headers.contains_key(header::IF_RANGE)
        && headers.get_all(header::RANGE).iter().count() == 1
        && headers
            .get(header::RANGE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| {
                value
                    .trim()
                    .split_once('=')
                    .map(|(unit, _)| unit.to_ascii_lowercase())
            })
            .is_some_and(|unit| unit == "bytes");

    let vault_dir = handle.dir;
    let relative = relative_path.to_string();
    // Hold the streaming permit across sidecar decryption, opening and range
    // sizing so all blocking crypto work for a download shares the same bound.
    let permit = state.acquire_stream_slot().await;
    let (decrypted, resolved_filename, total_size) = run_blocking(move || {
        let payload = resolve_payload(&vault_dir, &relative).map_err(ApiError::from)?;
        let sidecar = resolve_sidecar(&vault_dir, &payload).map_err(ApiError::from)?;
        let sidecar = match sidecar {
            Some(sidecar) => sidecar,
            None if legacy => {
                return Err(ApiError::internal("Metadata sidecar not found"));
            }
            None => {
                return Err(ApiError::new(
                    StatusCode::NOT_FOUND,
                    "metadata_not_found",
                    "Metadata sidecar not found",
                ));
            }
        };
        let resolved_filename = if hide_metadata {
            display_filename(&relative)
        } else {
            let metadata = decrypt_metadata_file(&identity, &sidecar).map_err(ApiError::from)?;
            metadata
                .filename
                .as_deref()
                .and_then(basename_from_metadata)
                .unwrap_or_else(|| display_filename(&relative))
        };
        let mut decrypted = DecryptedFile::open(&payload, &identity).map_err(ApiError::from)?;
        let total = if wants_total {
            Some(decrypted.plaintext_len().map_err(ApiError::from)?)
        } else {
            None
        };
        Ok((decrypted, resolved_filename, total))
    })
    .await?;

    let decision = match total_size {
        Some(total) => evaluate_range(&headers, total),
        None => RangeDecision::Full,
    };
    if decision == RangeDecision::Unsatisfiable {
        let total = total_size.unwrap_or(0);
        return Err(ApiError::range_not_satisfiable(total));
    }

    let body = spawn_decrypted_body(decrypted, decision, permit);
    let disposition = content_disposition(&resolved_filename);
    let mut builder = Response::builder()
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_DISPOSITION, disposition)
        .header(header::ACCEPT_RANGES, "bytes");
    match decision {
        RangeDecision::Partial { start, end } => {
            let length = end - start + 1;
            builder = builder
                .status(StatusCode::PARTIAL_CONTENT)
                .header(header::CONTENT_LENGTH, length.to_string())
                .header(
                    header::CONTENT_RANGE,
                    format!("bytes {start}-{end}/{}", total_size.unwrap_or(0)),
                );
        }
        _ => {
            builder = builder.status(StatusCode::OK);
        }
    }
    builder
        .body(body)
        .map_err(|error| ApiError::internal(format!("failed to build response: {error}")))
}

pub async fn download_v1(
    State(state): State<AppState>,
    Path((name, path)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    match download_service(&state, &name, &path, headers, true).await {
        Ok(response) => response,
        Err(error) => V1Error(error).into_response(),
    }
}

pub async fn download_v2(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<FileQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Response {
    let Path(name) = match path {
        Ok(path) => path,
        Err(rejection) => return map_path_rejection(rejection).into_response(),
    };
    let Query(query) = match query {
        Ok(query) => query,
        Err(rejection) => {
            return ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_query",
                rejection.body_text(),
            )
            .into_response()
        }
    };
    let path = match required_query_path(query.path) {
        Ok(path) => path,
        Err(error) => return error.into_response(),
    };
    match download_service(&state, &name, &path, headers, false).await {
        Ok(response) => response,
        Err(error) => error.into_response(),
    }
}
