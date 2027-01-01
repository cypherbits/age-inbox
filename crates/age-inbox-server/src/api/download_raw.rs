use axum::body::Body;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use tokio::io::{AsyncReadExt, AsyncSeekExt};

use age_inbox::paths::is_valid_name;
use age_inbox::storage::{ciphertext_size, resolve_payload};

use super::error::{ApiError, V1Error};
use super::http_range::{evaluate_range, RangeDecision};
use super::response::content_disposition;
use super::state::AppState;
use super::types::FileQuery;
use super::util::{load_vault, map_path_rejection, required_query_path, run_blocking};

fn raw_display_filename(relative_path: &str) -> String {
    relative_path
        .rsplit('/')
        .next()
        .filter(|name| !name.is_empty())
        .unwrap_or("file.age")
        .to_string()
}

async fn download_raw_service(
    state: &AppState,
    name: &str,
    relative_path: &str,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    if !is_valid_name(name) {
        return Err(ApiError::invalid_name());
    }
    if relative_path.is_empty() {
        return Err(ApiError::invalid_path("Invalid name or path"));
    }
    let handle = load_vault(state, name).await?;
    if !handle.config.permissions.allow_download {
        return Err(ApiError::permission_denied());
    }
    let vault_dir = handle.dir;
    let relative = relative_path.to_string();
    let (path, file_size) = run_blocking(move || {
        let path = resolve_payload(&vault_dir, &relative).map_err(ApiError::from)?;
        let size = ciphertext_size(&path).map_err(ApiError::from)?;
        Ok((path, size))
    })
    .await?;

    let decision = evaluate_range(&headers, file_size);
    let display_filename = raw_display_filename(relative_path);
    let disposition = content_disposition(&display_filename);

    match decision {
        RangeDecision::Unsatisfiable => Err(ApiError::range_not_satisfiable(file_size)),
        RangeDecision::Partial { start, end } => {
            let length = end - start + 1;
            let mut file = tokio::fs::File::open(&path)
                .await
                .map_err(|error| ApiError::internal(error.to_string()))?;
            file.seek(std::io::SeekFrom::Start(start))
                .await
                .map_err(|error| ApiError::internal(error.to_string()))?;
            let limited = file.take(length);
            let stream = tokio_util::io::ReaderStream::new(limited);
            Response::builder()
                .status(StatusCode::PARTIAL_CONTENT)
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .header(header::CONTENT_DISPOSITION, disposition)
                .header(header::CONTENT_LENGTH, length.to_string())
                .header(header::ACCEPT_RANGES, "bytes")
                .header(
                    header::CONTENT_RANGE,
                    format!("bytes {start}-{end}/{file_size}"),
                )
                .body(Body::from_stream(stream))
                .map_err(|error| ApiError::internal(error.to_string()))
        }
        RangeDecision::Full => {
            let file = tokio::fs::File::open(&path)
                .await
                .map_err(|error| ApiError::internal(error.to_string()))?;
            let stream = tokio_util::io::ReaderStream::new(file);
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .header(header::CONTENT_DISPOSITION, disposition)
                .header(header::CONTENT_LENGTH, file_size.to_string())
                .header(header::ACCEPT_RANGES, "bytes")
                .body(Body::from_stream(stream))
                .map_err(|error| ApiError::internal(error.to_string()))
        }
    }
}

pub async fn download_raw_v1(
    State(state): State<AppState>,
    Path((name, path)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    match download_raw_service(&state, &name, &path, headers).await {
        Ok(response) => response,
        Err(error) => V1Error(error).into_response(),
    }
}

pub async fn download_raw_v2(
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
    match download_raw_service(&state, &name, &path, headers).await {
        Ok(response) => response,
        Err(error) => error.into_response(),
    }
}
