use age_inbox::InboxError;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;

/// HTTP error with a stable machine-readable code and a human-readable message.
#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub content_range: Option<String>,
}

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            content_range: None,
        }
    }

    pub fn range_not_satisfiable(total_size: u64) -> Self {
        Self {
            status: StatusCode::RANGE_NOT_SATISFIABLE,
            code: "range_not_satisfiable",
            message: "Range not satisfiable".to_string(),
            content_range: Some(format!("bytes */{total_size}")),
        }
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", message)
    }

    pub fn permission_denied() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "Permission denied for this operation",
        )
    }

    pub fn subfolders_not_allowed() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "subfolders_not_allowed",
            "Subfolders not allowed by vault config",
        )
    }

    pub fn invalid_name() -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "invalid_name",
            "Invalid vault name",
        )
    }

    pub fn invalid_path(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_path", message)
    }

    pub fn invalid_multipart(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_multipart", message)
    }

    pub fn invalid_metadata(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_metadata", message)
    }

    pub fn payload_too_large(message: impl Into<String>) -> Self {
        Self::new(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large", message)
    }

    pub fn unsupported_media_type(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            message,
        )
    }

    pub fn missing_file() -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "missing_file",
            "Missing 'file' field in multipart form",
        )
    }

    pub fn missing_filename() -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "missing_filename",
            "Missing filename: provide non-empty 'filename' field or a filename in the multipart file part",
        )
    }

    pub fn missing_metadata() -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "missing_metadata",
            "Missing 'metadata' field in multipart form",
        )
    }

    pub fn invalid_public_key() -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "invalid_public_key",
            "Invalid age X25519 public key",
        )
    }

    pub fn vault_mode_not_allowed() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "vault_mode_not_allowed",
            "Operation not allowed in this vault mode",
        )
    }

    pub fn vault_locked(status: StatusCode) -> Self {
        Self::new(status, "vault_locked", "Vault is locked")
    }

    pub fn vault_unlock_expired(status: StatusCode) -> Self {
        Self::new(status, "vault_unlock_expired", "Vault unlock expired")
    }
}

impl From<InboxError> for ApiError {
    fn from(error: InboxError) -> Self {
        match error {
            InboxError::InvalidName => Self::invalid_name(),
            InboxError::InvalidSubpath => Self::invalid_path("Invalid name or path"),
            InboxError::InvalidPayloadPath => {
                Self::invalid_path("Path must point to an encrypted payload (.age)")
            }
            InboxError::VaultExists => {
                Self::new(StatusCode::CONFLICT, "vault_exists", "Vault already exists")
            }
            InboxError::VaultNotFound => {
                Self::new(StatusCode::NOT_FOUND, "vault_not_found", "Vault not found")
            }
            InboxError::VaultConfigMissing => Self::new(
                StatusCode::NOT_FOUND,
                "vault_config_missing",
                "Vault config missing",
            ),
            InboxError::InvalidConfig(message) => Self::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "invalid_vault_config",
                message,
            ),
            InboxError::MissingPermissions => Self::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "vault_permissions_missing",
                "Vault permissions are missing; update .inbox-age.config with explicit permissions",
            ),
            InboxError::InvalidRecipient(_) => Self::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "invalid_vault_key",
                "Invalid public key",
            ),
            InboxError::InvalidPassword => Self::new(
                StatusCode::UNAUTHORIZED,
                "invalid_password",
                "Invalid password",
            ),
            InboxError::FileNotFound => {
                Self::new(StatusCode::NOT_FOUND, "file_not_found", "File not found")
            }
            InboxError::InvalidMetadata(message) => Self::invalid_metadata(message),
            InboxError::MetadataTooLarge { limit } => {
                Self::payload_too_large(format!("Metadata exceeds the {limit}-byte limit"))
            }
            InboxError::InvalidRange => ApiError::new(
                StatusCode::RANGE_NOT_SATISFIABLE,
                "invalid_range",
                "Invalid byte range",
            ),
            InboxError::UnsupportedPassphrase => Self::new(
                StatusCode::BAD_REQUEST,
                "unsupported_encryption",
                "Passphrase encryption not supported",
            ),
            InboxError::ClientEncryptedVault => Self::vault_mode_not_allowed(),
            InboxError::InvalidEncryptedFile(message) => Self::new(
                StatusCode::BAD_REQUEST,
                "invalid_encrypted_file",
                format!("Invalid encrypted file: {message}"),
            ),
            InboxError::UnexpectedEof { .. } | InboxError::Crypto(_) => Self::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "crypto_error",
                "Failed to decrypt payload",
            ),
            InboxError::Io(_) => Self::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "storage_error",
                "Storage operation failed",
            ),
            InboxError::Serialize(_) => Self::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "metadata_error",
                "Failed to process metadata",
            ),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = Json(serde_json::json!({
            "error": {
                "code": self.code,
                "message": self.message,
            }
        }));
        let mut response = (self.status, body).into_response();
        if let Some(value) = self.content_range {
            if let Ok(header_value) = HeaderValue::from_str(&value) {
                response
                    .headers_mut()
                    .insert(header::CONTENT_RANGE, header_value);
            }
        }
        response
    }
}

/// Legacy error shape used by the original unversioned router.
pub struct V1Error(pub ApiError);

impl From<ApiError> for V1Error {
    fn from(error: ApiError) -> Self {
        Self(error)
    }
}

impl From<InboxError> for V1Error {
    fn from(error: InboxError) -> Self {
        Self(ApiError::from(error))
    }
}

impl IntoResponse for V1Error {
    fn into_response(self) -> Response {
        let error = self.0;
        if error.status == StatusCode::RANGE_NOT_SATISFIABLE {
            let mut response = (
                error.status,
                [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                "Range not satisfiable",
            )
                .into_response();
            if let Some(value) = error.content_range {
                if let Ok(header_value) = HeaderValue::from_str(&value) {
                    response
                        .headers_mut()
                        .insert(header::CONTENT_RANGE, header_value);
                }
            }
            response
        } else {
            (
                error.status,
                Json(serde_json::json!({ "error": error.message })),
            )
                .into_response()
        }
    }
}
