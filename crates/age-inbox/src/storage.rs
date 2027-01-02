use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::error::InboxError;
use crate::paths::{
    canonical_vault_dir, is_payload_name, is_valid_subpath, resolve_existing_file_in_root,
    resolve_sidecar_in_root,
};

/// A validated canonical vault directory that can resolve multiple entries
/// without repeating vault-root canonicalization and checks.
#[derive(Clone, Debug)]
pub struct VaultRoot {
    root: PathBuf,
}

/// A resolved payload together with the ciphertext size read while validating
/// that it is a regular file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedPayload {
    pub path: PathBuf,
    pub ciphertext_size: u64,
}

impl VaultRoot {
    /// Validates the vault directory once for subsequent operations.
    pub fn open(vault_dir: &Path) -> Result<Self, InboxError> {
        Ok(Self {
            root: canonical_vault_dir(vault_dir)?,
        })
    }

    /// Lists encrypted payload paths in deterministic order using this root.
    pub fn list_payloads(&self) -> Result<Vec<String>, InboxError> {
        let mut payloads = Vec::new();
        walk(&self.root, "", &mut payloads)?;
        payloads.sort();
        Ok(payloads)
    }

    /// Resolves a payload below this root and returns its ciphertext size.
    pub fn resolve_payload(&self, relative_path: &str) -> Result<ResolvedPayload, InboxError> {
        validate_payload_path(relative_path)?;
        let (path, ciphertext_size) = resolve_existing_file_in_root(&self.root, relative_path)?;
        Ok(ResolvedPayload {
            path,
            ciphertext_size,
        })
    }

    /// Resolves a payload's adjacent sidecar using this root.
    pub fn resolve_sidecar(&self, payload_path: &Path) -> Result<Option<PathBuf>, InboxError> {
        resolve_sidecar_in_root(&self.root, payload_path)
    }
}

fn validate_payload_path(relative_path: &str) -> Result<(), InboxError> {
    if !is_valid_subpath(relative_path) {
        return Err(InboxError::InvalidSubpath);
    }
    let file_name = relative_path.rsplit('/').next().unwrap_or(relative_path);
    if !is_payload_name(file_name) {
        return Err(InboxError::InvalidPayloadPath);
    }
    Ok(())
}

/// Lists encrypted payload paths (relative, `/` separated) in deterministic
/// order. Dotfiles, metadata sidecars, symlinks and non-payload files are
/// excluded. Payloads are returned even if their sidecar is missing; callers
/// decide how to treat incomplete deposits.
pub fn list_payloads(vault_dir: &Path) -> Result<Vec<String>, InboxError> {
    VaultRoot::open(vault_dir)?.list_payloads()
}

fn walk(dir: &Path, prefix: &str, out: &mut Vec<String>) -> Result<(), InboxError> {
    for entry in std::fs::read_dir(dir).map_err(InboxError::Io)? {
        let entry = entry.map_err(InboxError::Io)?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        let file_type = entry.file_type().map_err(InboxError::Io)?;
        if file_type.is_symlink() {
            continue;
        }
        let relative = if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}/{name}")
        };
        if file_type.is_dir() {
            walk(&entry.path(), &relative, out)?;
        } else if file_type.is_file() && is_payload_name(name) {
            out.push(relative);
        }
    }
    Ok(())
}

/// Resolves an encrypted payload below a vault, rejecting sidecars and paths
/// that escape the vault through `..`, absolute paths or symlinks.
pub fn resolve_payload(vault_dir: &Path, relative_path: &str) -> Result<PathBuf, InboxError> {
    validate_payload_path(relative_path)?;
    Ok(VaultRoot::open(vault_dir)?
        .resolve_payload(relative_path)?
        .path)
}

/// Resolves the sidecar belonging to an already-resolved payload. Returns
/// `Ok(None)` when the sidecar does not exist, and rejects symlinked or
/// out-of-vault sidecars.
pub fn resolve_sidecar(
    vault_dir: &Path,
    payload_path: &Path,
) -> Result<Option<PathBuf>, InboxError> {
    VaultRoot::open(vault_dir)?.resolve_sidecar(payload_path)
}

/// Deletes a payload and its adjacent sidecar after validating both paths.
/// Only payload filenames (not metadata sidecars) are accepted.
pub fn delete_payload(vault_dir: &Path, relative_path: &str) -> Result<(), InboxError> {
    let payload = resolve_payload(vault_dir, relative_path)?;
    let sidecar = resolve_sidecar(vault_dir, &payload)?;
    std::fs::remove_file(&payload).map_err(InboxError::Io)?;
    if let Some(sidecar) = sidecar {
        match std::fs::remove_file(sidecar) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(InboxError::Io(error)),
        }
    }
    Ok(())
}

/// Returns the ciphertext size on disk for an already-resolved payload.
pub fn ciphertext_size(payload_path: &Path) -> Result<u64, InboxError> {
    let metadata = std::fs::metadata(payload_path).map_err(InboxError::Io)?;
    Ok(metadata.len())
}

/// Checks whether a sidecar exists for a payload without requiring it to be
/// readable/decryptable yet.
pub fn sidecar_exists(vault_dir: &Path, payload_path: &Path) -> Result<bool, InboxError> {
    Ok(resolve_sidecar(vault_dir, payload_path)?.is_some())
}
