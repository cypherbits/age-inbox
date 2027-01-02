use serde::{Deserialize, Serialize};
use std::path::Path;

use crate::error::InboxError;

/// Encryption and unlock policy stored in `.inbox-age.config`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VaultMode {
    /// Server receives plaintext uploads, encrypts them, and can unlock for
    /// decrypted reads.
    #[default]
    Server,
    /// Server stores only client-encrypted deposits and never unlocks them.
    Client,
}

impl VaultMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Client => "client",
        }
    }
}

/// Per-vault operation flags stored in `.inbox-age.config`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultPermissions {
    pub allow_subfolders: bool,
    pub allow_upload: bool,
    pub allow_download: bool,
    pub allow_list: bool,
    pub allow_delete: bool,
    pub allow_metadata: bool,
    pub allow_lock_unlock: bool,
}

impl Default for VaultPermissions {
    fn default() -> Self {
        Self {
            allow_subfolders: false,
            allow_upload: true,
            allow_download: true,
            allow_list: true,
            allow_delete: true,
            allow_metadata: true,
            allow_lock_unlock: true,
        }
    }
}

/// Parsed contents of `.inbox-age.config`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultConfig {
    pub public_key: String,
    pub permissions: VaultPermissions,
    pub mode: VaultMode,
}

const CONFIG_FILE_NAME: &str = ".inbox-age.config";

/// Reads and strictly parses a vault configuration file.
pub fn read_vault_config_file(vault_dir: &Path) -> Result<VaultConfig, InboxError> {
    let config_path = vault_dir.join(CONFIG_FILE_NAME);
    let content = std::fs::read_to_string(&config_path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            InboxError::VaultConfigMissing
        } else {
            InboxError::Io(error)
        }
    })?;
    parse_vault_config(&content)
}

/// Parses the line-oriented vault config. Permissions are mandatory and must
/// include every flag; missing or malformed permissions are never replaced by
/// permissive defaults. The historical `allow-subfolders` line is tolerated
/// only when complete permissions are present and agree with it.
pub fn parse_vault_config(content: &str) -> Result<VaultConfig, InboxError> {
    let mut inbox_name: Option<String> = None;
    let mut public_key: Option<String> = None;
    let mut permissions: Option<VaultPermissions> = None;
    let mut mode: Option<VaultMode> = None;
    let mut legacy_allow_subfolders: Option<bool> = None;

    for (index, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let line_number = index + 1;
        let (key, value) = line.split_once(':').ok_or_else(|| {
            InboxError::InvalidConfig(format!("line {line_number}: expected 'key: value'"))
        })?;
        let key = key.trim();
        let value = value.trim();
        match key {
            "inbox-name" => {
                if inbox_name.is_some() {
                    return Err(InboxError::InvalidConfig(format!(
                        "line {line_number}: duplicate inbox-name"
                    )));
                }
                if value.is_empty() || value.chars().any(char::is_control) {
                    return Err(InboxError::InvalidConfig(format!(
                        "line {line_number}: invalid inbox-name"
                    )));
                }
                inbox_name = Some(value.to_string());
            }
            "public-key" => {
                if public_key.is_some() {
                    return Err(InboxError::InvalidConfig(format!(
                        "line {line_number}: duplicate public-key"
                    )));
                }
                if value.is_empty() {
                    return Err(InboxError::InvalidConfig(format!(
                        "line {line_number}: empty public-key"
                    )));
                }
                let recipient: age::x25519::Recipient = value.parse().map_err(|error| {
                    InboxError::InvalidConfig(format!(
                        "line {line_number}: invalid public-key: {error}"
                    ))
                })?;
                public_key = Some(recipient.to_string());
            }
            "mode" => {
                if mode.is_some() {
                    return Err(InboxError::InvalidConfig(format!(
                        "line {line_number}: duplicate mode"
                    )));
                }
                mode = Some(match value {
                    "server" => VaultMode::Server,
                    "client" => VaultMode::Client,
                    _ => {
                        return Err(InboxError::InvalidConfig(format!(
                            "line {line_number}: mode must be server or client"
                        )))
                    }
                });
            }
            "permissions" => {
                if permissions.is_some() {
                    return Err(InboxError::InvalidConfig(format!(
                        "line {line_number}: duplicate permissions"
                    )));
                }
                let parsed: VaultPermissions = serde_json::from_str(value).map_err(|error| {
                    InboxError::InvalidConfig(format!(
                        "line {line_number}: invalid permissions JSON: {error}"
                    ))
                })?;
                permissions = Some(parsed);
            }
            // Historical configs wrote this alongside permissions. It is never
            // used as a fallback; the complete permissions object is required.
            "allow-subfolders" => {
                if legacy_allow_subfolders.is_some() {
                    return Err(InboxError::InvalidConfig(format!(
                        "line {line_number}: duplicate allow-subfolders"
                    )));
                }
                let parsed = match value {
                    "true" => true,
                    "false" => false,
                    _ => {
                        return Err(InboxError::InvalidConfig(format!(
                            "line {line_number}: allow-subfolders must be true or false"
                        )))
                    }
                };
                legacy_allow_subfolders = Some(parsed);
            }
            _ => {
                return Err(InboxError::InvalidConfig(format!(
                    "line {line_number}: unknown field '{key}'"
                )))
            }
        }
    }

    let public_key =
        public_key.ok_or_else(|| InboxError::InvalidConfig("missing public-key".to_string()))?;
    let Some(permissions) = permissions else {
        return Err(InboxError::MissingPermissions);
    };
    if let Some(legacy) = legacy_allow_subfolders {
        if legacy != permissions.allow_subfolders {
            return Err(InboxError::InvalidConfig(
                "allow-subfolders conflicts with permissions.allow_subfolders".to_string(),
            ));
        }
    }
    let _ = inbox_name;
    Ok(VaultConfig {
        public_key,
        permissions,
        mode: mode.unwrap_or_default(),
    })
}

pub(crate) fn config_file_name() -> &'static str {
    CONFIG_FILE_NAME
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_permissions_missing_instead_of_defaulting() {
        let key = crate::crypto::derive_keys("p", "v")
            .unwrap()
            .recipient
            .to_string();
        let raw = format!("inbox-name: v\npublic-key: {key}\n");
        let error = parse_vault_config(&raw).unwrap_err();
        assert!(matches!(error, InboxError::MissingPermissions));
    }
}
