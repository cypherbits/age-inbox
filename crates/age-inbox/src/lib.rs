#![allow(deprecated)] // Classic X25519 is the existing on-disk vault format.
//! Age Inbox library: deterministic vault identities, streaming age
//! encryption/decryption and safe vault storage without an HTTP runtime.

pub mod content;
pub mod crypto;
pub mod error;
pub mod paths;

#[cfg(feature = "storage-json")]
pub mod config;
#[cfg(feature = "storage-json")]
pub mod metadata;
#[cfg(feature = "storage-json")]
pub mod storage;
#[cfg(feature = "storage-json")]
pub mod vault;

pub use error::InboxError;

#[cfg(feature = "storage-json")]
pub use config::{VaultConfig, VaultMode, VaultPermissions};
#[cfg(feature = "storage-json")]
pub use metadata::FileMetadata;
