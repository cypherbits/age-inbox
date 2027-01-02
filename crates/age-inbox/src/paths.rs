use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::error::InboxError;

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

fn is_portable_segment(segment: &str) -> bool {
    if segment.is_empty() || segment == "." || segment == ".." {
        return false;
    }
    if segment.ends_with(['.', ' ']) {
        return false;
    }
    if segment.chars().any(|character| {
        character.is_control()
            || matches!(
                character,
                '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*'
            )
    }) {
        return false;
    }
    let stem = segment.split('.').next().unwrap_or(segment);
    !WINDOWS_RESERVED_NAMES
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(stem))
}

/// Checks a vault name as a single, portable path component. The same rules
/// are applied on every operating system so a vault can be moved between
/// Windows and Unix hosts.
pub fn is_valid_name(name: &str) -> bool {
    is_portable_segment(name)
}

/// Checks a relative `/`-separated path: no empty, dot or hidden segments.
pub fn is_valid_subpath(path: &str) -> bool {
    !path.is_empty()
        && path
            .split('/')
            .all(|segment| !segment.starts_with('.') && is_portable_segment(segment))
}

/// Returns the sidecar path for an encrypted payload. Plain `.age` names get
/// one `.meta.age` sibling; metadata sidecars and other names return `None`.
pub fn metadata_sidecar_for(path: &Path) -> Option<PathBuf> {
    let file_name = path.file_name()?.to_str()?;
    if !file_name.ends_with(".age") || file_name.ends_with(".meta.age") {
        return None;
    }
    let stem = file_name.strip_suffix(".age")?;
    Some(path.with_file_name(format!("{stem}.meta.age")))
}

/// Returns true for a payload filename (not a metadata sidecar).
pub fn is_payload_name(name: &str) -> bool {
    name.ends_with(".age") && !name.ends_with(".meta.age")
}

/// Resolves an existing vault directory and rejects symlinked vaults and
/// names that escape the vault root.
pub fn resolve_vault_dir(vaults_dir: &Path, name: &str) -> Result<PathBuf, InboxError> {
    if !is_valid_name(name) {
        return Err(InboxError::InvalidName);
    }
    let root = std::fs::canonicalize(vaults_dir).map_err(|error| {
        if error.kind() == ErrorKind::NotFound {
            InboxError::VaultNotFound
        } else {
            InboxError::Io(error)
        }
    })?;
    let candidate = root.join(name);
    let metadata = std::fs::symlink_metadata(&candidate).map_err(|error| {
        if error.kind() == ErrorKind::NotFound {
            InboxError::VaultNotFound
        } else {
            InboxError::Io(error)
        }
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(InboxError::VaultNotFound);
    }
    let canonical = std::fs::canonicalize(&candidate)?;
    if canonical.parent() != Some(root.as_path()) {
        return Err(InboxError::InvalidName);
    }
    Ok(canonical)
}

/// Validates and canonicalizes a vault directory passed directly by a caller.
pub fn canonical_vault_dir(vault_dir: &Path) -> Result<PathBuf, InboxError> {
    let metadata = std::fs::symlink_metadata(vault_dir).map_err(|error| {
        if error.kind() == ErrorKind::NotFound {
            InboxError::VaultNotFound
        } else {
            InboxError::Io(error)
        }
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(InboxError::VaultNotFound);
    }
    std::fs::canonicalize(vault_dir).map_err(InboxError::Io)
}

/// Resolves an existing file below a vault root and verifies that the
/// canonical result is still inside that root.
pub fn resolve_existing_file(vault_dir: &Path, relative_path: &str) -> Result<PathBuf, InboxError> {
    if !is_valid_subpath(relative_path) {
        return Err(InboxError::InvalidSubpath);
    }
    let root = canonical_vault_dir(vault_dir)?;
    resolve_existing_file_in_root(&root, relative_path).map(|(path, _)| path)
}

/// Resolves a file using an already validated canonical root. The relative path
/// must have passed `is_valid_subpath`.
pub(crate) fn resolve_existing_file_in_root(
    root: &Path,
    relative_path: &str,
) -> Result<(PathBuf, u64), InboxError> {
    let mut current = root.to_path_buf();
    let mut segments = relative_path.split('/').peekable();
    while let Some(segment) = segments.next() {
        current.push(segment);
        let metadata = std::fs::symlink_metadata(&current).map_err(|error| {
            if error.kind() == ErrorKind::NotFound {
                InboxError::FileNotFound
            } else {
                InboxError::Io(error)
            }
        })?;
        if metadata.file_type().is_symlink() {
            return Err(InboxError::InvalidSubpath);
        }
        if segments.peek().is_some() && !metadata.is_dir() {
            return Err(InboxError::FileNotFound);
        }
    }
    let canonical = std::fs::canonicalize(&current).map_err(InboxError::Io)?;
    if !canonical.starts_with(root) {
        return Err(InboxError::InvalidSubpath);
    }
    let metadata = match std::fs::metadata(&canonical) {
        Ok(metadata) if metadata.is_file() => metadata,
        _ => return Err(InboxError::FileNotFound),
    };
    Ok((canonical, metadata.len()))
}

/// Resolves the sidecar for an already-resolved payload using a validated
/// canonical vault root.
#[cfg(feature = "storage-json")]
pub(crate) fn resolve_sidecar_in_root(
    root: &Path,
    payload_path: &Path,
) -> Result<Option<PathBuf>, InboxError> {
    let Some(sidecar) = metadata_sidecar_for(payload_path) else {
        return Ok(None);
    };
    match std::fs::symlink_metadata(&sidecar) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(InboxError::Io(error)),
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(InboxError::InvalidSubpath);
            }
        }
    }
    let canonical = std::fs::canonicalize(&sidecar).map_err(InboxError::Io)?;
    if !canonical.starts_with(root) {
        return Err(InboxError::InvalidSubpath);
    }
    Ok(Some(canonical))
}

/// Ensures an optional relative subdirectory exists below a vault without
/// following symlinks, then returns the canonical directory.
#[cfg(feature = "storage-json")]
pub(crate) fn prepare_subdir(
    vault_dir: &Path,
    subdir: Option<&str>,
) -> Result<(PathBuf, Option<String>), InboxError> {
    let root = canonical_vault_dir(vault_dir)?;
    let Some(relative) = subdir else {
        return Ok((root, None));
    };
    if !is_valid_subpath(relative) {
        return Err(InboxError::InvalidSubpath);
    }
    let mut current = root.clone();
    for segment in relative.split('/') {
        current.push(segment);
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(InboxError::InvalidSubpath);
                }
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {
                match std::fs::create_dir(&current) {
                    Ok(()) => {}
                    Err(create_error) if create_error.kind() == ErrorKind::AlreadyExists => {
                        // Another upload created this directory between the stat
                        // and create_dir calls. Re-check that it is still a real
                        // directory rather than a symlink or file.
                        let metadata =
                            std::fs::symlink_metadata(&current).map_err(InboxError::Io)?;
                        if metadata.file_type().is_symlink() || !metadata.is_dir() {
                            return Err(InboxError::InvalidSubpath);
                        }
                    }
                    Err(create_error) => return Err(InboxError::Io(create_error)),
                }
            }
            Err(error) => return Err(InboxError::Io(error)),
        }
    }
    let canonical = std::fs::canonicalize(&current)?;
    if !canonical.starts_with(&root) {
        return Err(InboxError::InvalidSubpath);
    }
    Ok((canonical, Some(relative.to_string())))
}
