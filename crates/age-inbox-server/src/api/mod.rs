pub mod delete;
pub mod download;
pub mod download_raw;
mod error;
mod http_range;
pub mod list;
pub mod metadata;
mod response;
mod state;
mod types;
pub mod upload;
mod util;
pub mod vault;

use axum::{
    extract::{DefaultBodyLimit, Request},
    http::{header, HeaderName, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::{delete, get, post},
    Router,
};
use std::{env, str::FromStr, time::Duration};
use tower_http::cors::{Any, CorsLayer};

pub use error::{ApiError, V1Error};
pub use state::{
    max_concurrent_streams_from_env, spawn_expiry_reaper, AppState, DEFAULT_STREAM_CONCURRENCY,
    DEFAULT_UNLOCK_DURATION, MAX_CONCURRENT_STREAMS_ENV,
};
pub use types::{
    CreateInboxRes, EncryptedUploadResV2, FileMetadata, ListedFile, ListedFileV2, MetadataResV2,
    RawListedFile, RawListedFileV2, SessionResV2, UploadResV2,
};

fn env_var(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn get_max_body_size() -> usize {
    env_var("MAX_UPLOAD_SIZE_BYTES")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(1024 * 1024 * 1024)
}

fn parse_csv(raw: &str) -> impl Iterator<Item = &str> {
    raw.split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn parse_bool(raw: &str) -> bool {
    matches!(
        raw.to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn add_if_missing(target: &mut Vec<HeaderName>, required: HeaderName) {
    if !target.contains(&required) {
        target.push(required);
    }
}

fn validate_cors_credentials(
    allow_credentials: bool,
    wildcard_origin: bool,
    wildcard_methods: bool,
    wildcard_headers: bool,
    wildcard_expose: bool,
) -> Result<(), String> {
    if !allow_credentials {
        return Ok(());
    }
    if wildcard_origin {
        return Err(
            "CORS_ALLOW_CREDENTIALS=true cannot be combined with CORS_ALLOWED_ORIGINS=*"
                .to_string(),
        );
    }
    if wildcard_methods {
        return Err(
            "CORS_ALLOW_CREDENTIALS=true cannot be combined with CORS_ALLOWED_METHODS=*"
                .to_string(),
        );
    }
    if wildcard_headers {
        return Err(
            "CORS_ALLOW_CREDENTIALS=true cannot be combined with CORS_ALLOWED_HEADERS=*"
                .to_string(),
        );
    }
    if wildcard_expose {
        return Err(
            "CORS_ALLOW_CREDENTIALS=true cannot be combined with CORS_EXPOSE_HEADERS=*".to_string(),
        );
    }
    Ok(())
}

fn cors_layer_from_env() -> Result<Option<CorsLayer>, String> {
    let Some(origins_raw) = env_var("CORS_ALLOWED_ORIGINS") else {
        return Ok(None);
    };
    let methods_raw = env_var("CORS_ALLOWED_METHODS");
    let headers_raw = env_var("CORS_ALLOWED_HEADERS");
    let expose_raw = env_var("CORS_EXPOSE_HEADERS");
    let allow_credentials = env_var("CORS_ALLOW_CREDENTIALS")
        .as_deref()
        .is_some_and(parse_bool);

    validate_cors_credentials(
        allow_credentials,
        origins_raw == "*",
        methods_raw.as_deref() == Some("*"),
        headers_raw.as_deref() == Some("*"),
        expose_raw.as_deref() == Some("*"),
    )?;

    let mut cors = CorsLayer::new();

    if origins_raw == "*" {
        cors = cors.allow_origin(Any);
    } else {
        let origins = parse_csv(&origins_raw)
            .filter_map(|origin| HeaderValue::from_str(origin).ok())
            .collect::<Vec<_>>();

        if origins.is_empty() {
            tracing::warn!(
                "CORS_ALLOWED_ORIGINS is set but contains no valid origins; CORS disabled"
            );
            return Ok(None);
        }

        cors = cors.allow_origin(origins);
    }

    if let Some(methods_raw) = methods_raw {
        if methods_raw == "*" {
            cors = cors.allow_methods(Any);
        } else {
            let methods = parse_csv(&methods_raw)
                .filter_map(|method| Method::from_str(method).ok())
                .collect::<Vec<_>>();

            if !methods.is_empty() {
                cors = cors.allow_methods(methods);
            }
        }
    }

    if let Some(headers_raw) = headers_raw {
        if headers_raw == "*" {
            cors = cors.allow_headers(Any);
        } else {
            let mut headers = parse_csv(&headers_raw)
                .filter_map(|header_name| HeaderName::from_str(header_name).ok())
                .collect::<Vec<_>>();

            // Keep Range downloads and multipart/json uploads usable from browsers.
            add_if_missing(&mut headers, header::CONTENT_TYPE);
            add_if_missing(&mut headers, header::RANGE);

            if !headers.is_empty() {
                cors = cors.allow_headers(headers);
            }
        }
    }

    if let Some(expose_raw) = expose_raw {
        if expose_raw == "*" {
            cors = cors.expose_headers(Any);
        } else {
            let mut expose_headers = parse_csv(&expose_raw)
                .filter_map(|header_name| HeaderName::from_str(header_name).ok())
                .collect::<Vec<_>>();
            add_if_missing(&mut expose_headers, header::CONTENT_DISPOSITION);
            add_if_missing(&mut expose_headers, header::CONTENT_RANGE);
            add_if_missing(&mut expose_headers, header::ACCEPT_RANGES);
            if !expose_headers.is_empty() {
                cors = cors.expose_headers(expose_headers);
            }
        }
    }

    if allow_credentials {
        cors = cors.allow_credentials(true);
    }

    if let Some(max_age_raw) = env_var("CORS_MAX_AGE_SECS") {
        if let Ok(max_age) = max_age_raw.parse::<u64>() {
            cors = cors.max_age(Duration::from_secs(max_age));
        }
    }

    Ok(Some(cors))
}

async fn v2_not_found() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "route_not_found", "Route not found")
}

async fn v2_method_not_allowed() -> ApiError {
    ApiError::new(
        StatusCode::METHOD_NOT_ALLOWED,
        "method_not_allowed",
        "Method not allowed",
    )
}

async fn no_store(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn versioned_routers() -> (Router<AppState>, Router<AppState>) {
    let v1 = Router::new()
        .route("/inbox", post(vault::create_v1))
        .route("/inbox/{name}/config", get(vault::config_v1))
        .route("/inbox/{name}/upload", post(upload::upload_root_v1))
        .route("/inbox/{name}/upload/{*path}", post(upload::upload_path_v1))
        .route("/inbox/{name}/unlock", post(vault::unlock_v1))
        .route("/inbox/{name}/lock", post(vault::lock_v1))
        .route(
            "/inbox/{name}/list",
            get(list::list_v1).layer(middleware::from_fn(no_store)),
        )
        .route(
            "/inbox/{name}/download/{*path}",
            get(download::download_v1).layer(middleware::from_fn(no_store)),
        )
        .route(
            "/inbox/{name}/metadata/{*path}",
            get(metadata::metadata_v1).layer(middleware::from_fn(no_store)),
        )
        .route("/inbox/{name}/delete/{*path}", delete(delete::delete_v1))
        .route("/inbox/{name}/raw/list", get(list::raw_list_v1))
        .route(
            "/inbox/{name}/raw/download/{*path}",
            get(download_raw::download_raw_v1),
        )
        .route(
            "/inbox/{name}/raw/delete/{*path}",
            delete(delete::delete_raw_v1),
        );

    // Nested under /v2 so this router's JSON 404/405 fallbacks never apply
    // to legacy /inbox routes.
    let v2 = Router::new()
        .route("/inbox", post(vault::create_v2))
        .route("/inbox/{name}/config", get(vault::config_v2))
        .route("/inbox/{name}/upload", post(upload::upload_v2))
        .route(
            "/inbox/{name}/upload-encrypted",
            post(upload::upload_encrypted_v2),
        )
        .route("/inbox/{name}/unlock", post(vault::unlock_v2))
        .route("/inbox/{name}/lock", post(vault::lock_v2))
        .route(
            "/inbox/{name}/list",
            get(list::list_v2).layer(middleware::from_fn(no_store)),
        )
        .route(
            "/inbox/{name}/download",
            get(download::download_v2).layer(middleware::from_fn(no_store)),
        )
        .route(
            "/inbox/{name}/metadata",
            get(metadata::metadata_v2).layer(middleware::from_fn(no_store)),
        )
        .route("/inbox/{name}/delete", delete(delete::delete_v2))
        .route("/inbox/{name}/raw/list", get(list::raw_list_v2))
        .route(
            "/inbox/{name}/raw/download",
            get(download_raw::download_raw_v2),
        )
        .route(
            "/inbox/{name}/raw/metadata",
            get(download_raw::download_metadata_raw_v2),
        )
        .route("/inbox/{name}/raw/delete", delete(delete::delete_raw_v2))
        .fallback(v2_not_found)
        .method_not_allowed_fallback(v2_method_not_allowed);

    (v1, Router::new().nest("/v2", v2))
}

/// Builds the router using `MAX_UPLOAD_SIZE_BYTES` from the environment.
///
/// Prefer [`try_router`] in long-running services so an invalid CORS
/// configuration can be reported as a startup error instead of a panic.
pub fn router(state: AppState) -> Router {
    try_router(state).unwrap_or_else(|error| panic!("invalid server configuration: {error}"))
}

/// Fallible router builder using `MAX_UPLOAD_SIZE_BYTES`.
pub fn try_router(state: AppState) -> Result<Router, String> {
    try_router_with_max_body_size(state, get_max_body_size())
}

/// Builds the router with an explicit body limit (useful for embedders and
/// tests that exercise the 413 path).
///
/// Prefer [`try_router_with_max_body_size`] when configuration comes from
/// untrusted environment variables.
pub fn router_with_max_body_size(state: AppState, max_body_size: usize) -> Router {
    try_router_with_max_body_size(state, max_body_size)
        .unwrap_or_else(|error| panic!("invalid server configuration: {error}"))
}

/// Fallible router builder with an explicit body limit. Invalid CORS
/// combinations (for example wildcard origins with credentials) return an
/// error instead of panicking inside `tower-http`.
pub fn try_router_with_max_body_size(
    state: AppState,
    max_body_size: usize,
) -> Result<Router, String> {
    let cors_layer = cors_layer_from_env()?;
    let (v1, v2) = versioned_routers();
    let router = v1
        .merge(v2)
        .layer(DefaultBodyLimit::max(max_body_size))
        .with_state(state);

    if let Some(cors_layer) = cors_layer {
        tracing::info!("CORS enabled via environment variables");
        Ok(router.layer(cors_layer))
    } else {
        Ok(router)
    }
}

#[cfg(test)]
mod tests {
    use super::validate_cors_credentials;

    #[test]
    fn rejects_credentials_with_every_wildcard_dimension() {
        assert!(validate_cors_credentials(true, true, false, false, false).is_err());
        assert!(validate_cors_credentials(true, false, true, false, false).is_err());
        assert!(validate_cors_credentials(true, false, false, true, false).is_err());
        assert!(validate_cors_credentials(true, false, false, false, true).is_err());
        assert!(validate_cors_credentials(true, false, false, false, false).is_ok());
        assert!(validate_cors_credentials(false, true, true, true, true).is_ok());
    }
}
