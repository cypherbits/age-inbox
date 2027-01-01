use axum::extract::multipart::{Multipart, MultipartError, MultipartRejection};
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{FromRequest, Path, Query, Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::Value;
use std::collections::HashMap;
use std::io::{self, Read};
use tokio::sync::mpsc;

use age_inbox::metadata::{validate_metadata, FileMetadata};
use age_inbox::paths::is_valid_name;
use age_inbox::vault::{PublishedUpload, UploadStaging};

use super::error::{ApiError, V1Error};
use super::response::is_multipart_content_type;
use super::state::AppState;
use super::types::{GenericRes, UploadQuery, UploadResV2};
use super::util::{load_vault, map_path_rejection};

const MAX_FIELD_BYTES: usize = 64 * 1024;
const UPLOAD_CHANNEL_CAPACITY: usize = 8;

enum UploadInput {
    Data(Vec<u8>),
    Finish(FileMetadata),
}

struct UploadChannelReader {
    receiver: mpsc::Receiver<UploadInput>,
    pending: Vec<u8>,
    pending_offset: usize,
    metadata: Option<FileMetadata>,
    finished: bool,
}

impl UploadChannelReader {
    fn new(receiver: mpsc::Receiver<UploadInput>) -> Self {
        Self {
            receiver,
            pending: Vec::new(),
            pending_offset: 0,
            metadata: None,
            finished: false,
        }
    }

    fn finish_metadata(mut self) -> io::Result<FileMetadata> {
        self.metadata.take().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "upload completed without metadata",
            )
        })
    }
}

impl Read for UploadChannelReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        loop {
            if self.pending_offset < self.pending.len() {
                let available = &self.pending[self.pending_offset..];
                let copied = available.len().min(buffer.len());
                buffer[..copied].copy_from_slice(&available[..copied]);
                self.pending_offset += copied;
                if self.pending_offset == self.pending.len() {
                    self.pending.clear();
                    self.pending_offset = 0;
                }
                return Ok(copied);
            }
            if self.finished {
                return Ok(0);
            }
            match self.receiver.blocking_recv() {
                Some(UploadInput::Data(data)) => {
                    if data.is_empty() {
                        continue;
                    }
                    self.pending = data;
                    self.pending_offset = 0;
                }
                Some(UploadInput::Finish(metadata)) => {
                    self.metadata = Some(metadata);
                    self.finished = true;
                    return Ok(0);
                }
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "upload stream ended before completion",
                    ))
                }
            }
        }
    }
}

fn map_multipart_error(error: MultipartError) -> ApiError {
    if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
        ApiError::payload_too_large("Request payload is too large")
    } else {
        ApiError::invalid_multipart(error.body_text())
    }
}

fn map_multipart_rejection(rejection: MultipartRejection) -> ApiError {
    ApiError::invalid_multipart(rejection.body_text())
}

async fn upload_service(
    state: &AppState,
    name: &str,
    subdir: Option<String>,
    request: Request,
) -> Result<PublishedUpload, ApiError> {
    if !is_valid_name(name) {
        return Err(ApiError::invalid_name());
    }
    let handle = load_vault(state, name).await?;
    if !handle.config.permissions.allow_upload {
        return Err(ApiError::permission_denied());
    }
    if let Some(path) = &subdir {
        if !handle.config.permissions.allow_subfolders {
            return Err(ApiError::subfolders_not_allowed());
        }
        if !age_inbox::paths::is_valid_subpath(path) {
            return Err(ApiError::invalid_path("Invalid subfolder path"));
        }
    }
    let recipient: age::x25519::Recipient = handle.config.public_key.parse().map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid_vault_key",
            "Invalid public key",
        )
    })?;
    if !is_multipart_content_type(request.headers()) {
        return Err(ApiError::unsupported_media_type(
            "Content-Type must be multipart/form-data",
        ));
    }

    let vault_dir = handle.dir;
    let stream_permit = state.acquire_stream_slot().await;
    let (sender, receiver) = mpsc::channel::<UploadInput>(UPLOAD_CHANNEL_CAPACITY);
    let blocking_handle =
        tokio::task::spawn_blocking(move || -> Result<PublishedUpload, ApiError> {
            let _permit = stream_permit;
            let mut staging = UploadStaging::create(&vault_dir, subdir.as_deref(), &recipient)
                .map_err(ApiError::from)?;
            let mut reader = UploadChannelReader::new(receiver);
            staging.write_payload(&mut reader).map_err(ApiError::from)?;
            let metadata = reader
                .finish_metadata()
                .map_err(|error| ApiError::from(age_inbox::InboxError::Io(error)))?;
            staging.finish(&metadata).map_err(ApiError::from)
        });

    let state_for_multipart = state.clone();
    let parse_result = parse_multipart(request, &state_for_multipart, &sender).await;
    drop(sender);
    let task_result = blocking_handle
        .await
        .map_err(|error| ApiError::internal(format!("upload task failed: {error}")))?;

    match (parse_result, task_result) {
        (Ok(()), Ok(published)) => Ok(published),
        (Ok(()), Err(error)) => Err(error),
        (Err(parse_error), Ok(_)) => Err(parse_error),
        (Err(parse_error), Err(task_error)) => {
            if parse_error.code == WRITER_CLOSED_CODE {
                Err(task_error)
            } else {
                Err(parse_error)
            }
        }
    }
}

const WRITER_CLOSED_CODE: &str = "_upload_writer_closed";

async fn send_input(
    sender: &mpsc::Sender<UploadInput>,
    input: UploadInput,
) -> Result<(), ApiError> {
    sender.send(input).await.map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            WRITER_CLOSED_CODE,
            "Upload writer stopped",
        )
    })
}

async fn parse_multipart(
    request: Request,
    state: &AppState,
    sender: &mpsc::Sender<UploadInput>,
) -> Result<(), ApiError> {
    let mut multipart = Multipart::from_request(request, state)
        .await
        .map_err(map_multipart_rejection)?;
    let mut found_file = false;
    let mut file_bytes = 0u64;
    let mut part_filename: Option<String> = None;
    let mut form_filename: Option<String> = None;
    let mut origin: Option<String> = None;
    let mut extended_json: Option<HashMap<String, Value>> = None;
    let mut extra_fields: HashMap<String, Value> = HashMap::new();

    while let Some(mut field) = multipart.next_field().await.map_err(map_multipart_error)? {
        let field_name = field
            .name()
            .ok_or_else(|| ApiError::invalid_multipart("multipart field is missing a name"))?
            .to_string();
        if field_name.is_empty() {
            return Err(ApiError::invalid_multipart(
                "multipart field name cannot be empty",
            ));
        }
        if field_name == "file" {
            if found_file {
                return Err(ApiError::invalid_multipart(
                    "Exactly one 'file' field is allowed",
                ));
            }
            found_file = true;
            if let Some(filename) = field.file_name() {
                let trimmed = filename.trim();
                if !trimmed.is_empty() {
                    part_filename = Some(trimmed.to_string());
                }
            }
            while let Some(chunk) = field.chunk().await.map_err(map_multipart_error)? {
                file_bytes += chunk.len() as u64;
                send_input(sender, UploadInput::Data(chunk.to_vec())).await?;
            }
            continue;
        }

        let mut bytes = Vec::new();
        while let Some(chunk) = field.chunk().await.map_err(map_multipart_error)? {
            if bytes.len().saturating_add(chunk.len()) > MAX_FIELD_BYTES {
                return Err(ApiError::payload_too_large(format!(
                    "Field '{}' exceeds the {}-byte limit",
                    field_name, MAX_FIELD_BYTES
                )));
            }
            bytes.extend_from_slice(&chunk);
        }
        let text = String::from_utf8(bytes).map_err(|_| {
            ApiError::invalid_metadata(format!("Field '{}' is not valid UTF-8", field_name))
        })?;
        match field_name.as_str() {
            "filename" => {
                if form_filename.is_some() {
                    return Err(ApiError::invalid_multipart("Duplicate 'filename' field"));
                }
                let trimmed = text.trim();
                form_filename = Some(trimmed.to_string());
            }
            "origin" => {
                if origin.is_some() {
                    return Err(ApiError::invalid_multipart("Duplicate 'origin' field"));
                }
                origin = Some(text);
            }
            "extended" => {
                if extended_json.is_some() {
                    return Err(ApiError::invalid_multipart("Duplicate 'extended' field"));
                }
                let map: HashMap<String, Value> = serde_json::from_str(&text).map_err(|error| {
                    ApiError::invalid_metadata(format!("Invalid 'extended' JSON: {error}"))
                })?;
                extended_json = Some(map);
            }
            _ => {
                if extra_fields
                    .insert(field_name.clone(), Value::String(text))
                    .is_some()
                {
                    return Err(ApiError::invalid_metadata(format!(
                        "Duplicate metadata field '{}'",
                        field_name
                    )));
                }
            }
        }
    }

    if !found_file {
        return Err(ApiError::missing_file());
    }
    let filename = form_filename
        .filter(|name| !name.is_empty())
        .or(part_filename)
        .ok_or_else(ApiError::missing_filename)?;
    let mut extended = extended_json.unwrap_or_default();
    for (key, value) in extra_fields {
        if extended.insert(key.clone(), value).is_some() {
            return Err(ApiError::invalid_metadata(format!(
                "Metadata field '{}' is provided more than once",
                key
            )));
        }
    }
    let metadata = FileMetadata {
        filename: Some(filename),
        origin,
        filesize: Some(file_bytes),
        extended,
    };
    validate_metadata(&metadata).map_err(ApiError::from)?;
    send_input(sender, UploadInput::Finish(metadata)).await?;
    Ok(())
}

pub async fn upload_root_v1(
    State(state): State<AppState>,
    Path(name): Path<String>,
    request: Request,
) -> Result<Json<GenericRes>, V1Error> {
    let published = upload_service(&state, &name, None, request)
        .await
        .map_err(V1Error)?;
    Ok(Json(GenericRes {
        message: format!("File {} uploaded successfully", published.relative_path),
    }))
}

pub async fn upload_path_v1(
    State(state): State<AppState>,
    Path((name, path)): Path<(String, String)>,
    request: Request,
) -> Result<Json<GenericRes>, V1Error> {
    let published = upload_service(&state, &name, Some(path), request)
        .await
        .map_err(V1Error)?;
    Ok(Json(GenericRes {
        message: format!("File {} uploaded successfully", published.relative_path),
    }))
}

pub async fn upload_v2(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<UploadQuery>, QueryRejection>,
    request: Request,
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
    match upload_service(&state, &name, query.path, request).await {
        Ok(published) => (
            StatusCode::OK,
            Json(UploadResV2 {
                path: published.relative_path,
                plaintext_size: published.plaintext_size,
            }),
        )
            .into_response(),
        Err(error) => error.into_response(),
    }
}
