use age_inbox::config::VaultMode;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Permissions accepted by `POST /inbox` (all fields optional).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateInboxPermissionsReq {
    pub allow_subfolders: Option<bool>,
    pub allow_upload: Option<bool>,
    pub allow_download: Option<bool>,
    pub allow_list: Option<bool>,
    pub allow_delete: Option<bool>,
    pub allow_metadata: Option<bool>,
    pub allow_lock_unlock: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateInboxReq {
    pub name: String,
    pub password: String,
    pub permissions: Option<CreateInboxPermissionsReq>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateInboxV2Req {
    pub name: String,
    pub mode: Option<VaultMode>,
    pub password: Option<String>,
    pub public_key: Option<String>,
    pub permissions: Option<CreateInboxPermissionsReq>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CreateInboxRes {
    pub success: bool,
    pub public_key: String,
}

#[derive(Debug, Serialize)]
pub struct GenericRes {
    pub message: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnlockReq {
    pub password: String,
}

/// Legacy metadata response shape.
#[derive(Debug, Serialize, Deserialize, Default)]
pub struct FileMetadata {
    pub filename: Option<String>,
    pub origin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filesize: Option<u64>,
    #[serde(flatten)]
    pub extended: HashMap<String, serde_json::Value>,
}

impl From<age_inbox::metadata::FileMetadata> for FileMetadata {
    fn from(value: age_inbox::metadata::FileMetadata) -> Self {
        Self {
            filename: value.filename,
            origin: value.origin,
            filesize: value.filesize,
            extended: value.extended,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ListedFile {
    pub path: String,
    pub filename: Option<String>,
    pub origin: Option<String>,
    /// Ciphertext size on disk (legacy field name).
    pub size: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RawListedFile {
    pub path: String,
    pub size: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UploadQuery {
    pub path: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileQuery {
    pub path: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct UploadResV2 {
    pub path: String,
    pub plaintext_size: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct EncryptedUploadResV2 {
    pub path: String,
    pub ciphertext_size: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ListedFileV2 {
    pub path: String,
    pub filename: Option<String>,
    pub origin: Option<String>,
    pub ciphertext_size: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RawListedFileV2 {
    pub path: String,
    pub ciphertext_size: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct MetadataResV2 {
    pub filename: Option<String>,
    pub origin: Option<String>,
    pub plaintext_size: Option<u64>,
    pub ciphertext_size: u64,
    /// Custom metadata is nested so user-controlled keys can never collide
    /// with or duplicate the server-provided size fields.
    pub extended: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SessionResV2 {
    pub message: String,
    pub expires_in_seconds: u64,
}

#[derive(Debug)]
pub struct FileEntry {
    pub path: String,
    pub filename: Option<String>,
    pub origin: Option<String>,
    pub ciphertext_size: u64,
}
