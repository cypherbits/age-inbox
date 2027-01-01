use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufWriter, Read, Seek, Write};
use std::path::Path;

use crate::content::{DecryptedFile, MAX_METADATA_BYTES};
use crate::error::InboxError;

/// Reserved metadata keys that cannot be supplied through `extended`.
pub const RESERVED_METADATA_KEYS: [&str; 3] = ["filename", "origin", "filesize"];

/// Metadata stored in a `.meta.age` sidecar. `filesize`, when present, is the
/// plaintext byte count recorded at upload time. `extended` fields are
/// flattened into the JSON object.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct FileMetadata {
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(default)]
    pub origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filesize: Option<u64>,
    #[serde(flatten)]
    pub extended: HashMap<String, Value>,
}

/// Validates metadata rules independent of the HTTP layer.
pub fn validate_metadata(metadata: &FileMetadata) -> Result<(), InboxError> {
    for key in RESERVED_METADATA_KEYS {
        if metadata.extended.contains_key(key) {
            return Err(InboxError::InvalidMetadata(format!(
                "extended metadata cannot replace reserved field '{key}'"
            )));
        }
    }
    if let Some(filename) = &metadata.filename {
        if filename.trim().is_empty() {
            return Err(InboxError::InvalidMetadata(
                "filename cannot be empty".to_string(),
            ));
        }
        if filename.chars().any(char::is_control) {
            return Err(InboxError::InvalidMetadata(
                "filename cannot contain control characters".to_string(),
            ));
        }
    }
    Ok(())
}

/// Serializes metadata as JSON and enforces the serialized size limit.
pub fn serialize_metadata(metadata: &FileMetadata) -> Result<Vec<u8>, InboxError> {
    validate_metadata(metadata)?;
    let bytes =
        serde_json::to_vec(metadata).map_err(|error| InboxError::Serialize(error.to_string()))?;
    if bytes.len() > MAX_METADATA_BYTES {
        return Err(InboxError::MetadataTooLarge {
            limit: MAX_METADATA_BYTES,
        });
    }
    Ok(bytes)
}

/// Parses metadata from decrypted JSON bytes.
pub fn parse_metadata(bytes: &[u8]) -> Result<FileMetadata, InboxError> {
    let metadata: FileMetadata =
        serde_json::from_slice(bytes).map_err(|error| InboxError::Serialize(error.to_string()))?;
    for key in RESERVED_METADATA_KEYS {
        if metadata.extended.contains_key(key) {
            return Err(InboxError::InvalidMetadata(format!(
                "extended metadata cannot replace reserved field '{key}'"
            )));
        }
    }
    Ok(metadata)
}

/// Serializes and encrypts metadata to an age writer.
pub fn encrypt_metadata_to_writer<W: Write + ?Sized>(
    recipient: &age::x25519::Recipient,
    metadata: &FileMetadata,
    writer: &mut W,
) -> Result<usize, InboxError> {
    let bytes = serialize_metadata(metadata)?;
    let len = bytes.len();
    let mut source = bytes.as_slice();
    crate::content::encrypt_reader_to_writer(recipient, &mut source, writer)?;
    Ok(len)
}

/// Serializes and encrypts metadata into a new age sidecar file.
pub fn encrypt_metadata_file(
    recipient: &age::x25519::Recipient,
    metadata: &FileMetadata,
    output_path: &Path,
) -> Result<usize, InboxError> {
    let file = File::create(output_path).map_err(InboxError::Io)?;
    let mut output = BufWriter::new(file);
    let written = encrypt_metadata_to_writer(recipient, metadata, &mut output)?;
    output.flush().map_err(InboxError::Io)?;
    Ok(written)
}

/// Decrypts metadata from an arbitrary seekable age source with a hard
/// plaintext-size limit.
pub fn decrypt_metadata_from_reader<R: Read + Seek>(
    identity: &age::x25519::Identity,
    source: R,
) -> Result<FileMetadata, InboxError> {
    let mut decrypted = DecryptedFile::new(source, identity)?;
    let bytes = decrypted.read_all_limited(MAX_METADATA_BYTES)?;
    parse_metadata(&bytes)
}

/// Decrypts and parses a metadata sidecar file.
pub fn decrypt_metadata_file(
    identity: &age::x25519::Identity,
    encrypted_path: &Path,
) -> Result<FileMetadata, InboxError> {
    let file = File::open(encrypted_path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            InboxError::FileNotFound
        } else {
            InboxError::Io(error)
        }
    })?;
    decrypt_metadata_from_reader(identity, file)
}
