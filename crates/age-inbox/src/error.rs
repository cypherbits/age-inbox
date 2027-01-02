use std::fmt::{Display, Formatter};

/// Errors returned by the Age Inbox library.
#[derive(Debug)]
pub enum InboxError {
    InvalidName,
    InvalidSubpath,
    InvalidPayloadPath,
    VaultExists,
    VaultNotFound,
    VaultConfigMissing,
    InvalidConfig(String),
    MissingPermissions,
    InvalidRecipient(String),
    InvalidPassword,
    FileNotFound,
    InvalidMetadata(String),
    MetadataTooLarge {
        limit: usize,
    },
    InvalidRange,
    UnexpectedEof {
        expected: u64,
        actual: u64,
    },
    UnsupportedPassphrase,
    ClientEncryptedVault,
    InvalidEncryptedFile(String),
    Io(std::io::Error),
    Crypto(String),
    #[cfg(feature = "storage-json")]
    Serialize(String),
}

impl Display for InboxError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidName => write!(f, "Invalid vault name"),
            Self::InvalidSubpath => write!(f, "Invalid relative path"),
            Self::InvalidPayloadPath => write!(f, "Path is not an encrypted payload"),
            Self::VaultExists => write!(f, "Vault already exists"),
            Self::VaultNotFound => write!(f, "Vault not found"),
            Self::VaultConfigMissing => write!(f, "Vault config missing"),
            Self::InvalidConfig(message) => write!(f, "Invalid vault config: {message}"),
            Self::MissingPermissions => write!(
                f,
                "Vault permissions are missing; update .inbox-age.config with explicit permissions"
            ),
            Self::InvalidRecipient(message) => write!(f, "Invalid recipient: {message}"),
            Self::InvalidPassword => write!(f, "Invalid password"),
            Self::FileNotFound => write!(f, "File not found"),
            Self::InvalidMetadata(message) => write!(f, "Invalid metadata: {message}"),
            Self::MetadataTooLarge { limit } => {
                write!(f, "Metadata exceeds the {limit}-byte limit")
            }
            Self::InvalidRange => write!(f, "Invalid byte range"),
            Self::UnexpectedEof { expected, actual } => write!(
                f,
                "Encrypted stream ended early: expected {expected} bytes, got {actual}"
            ),
            Self::UnsupportedPassphrase => {
                write!(f, "Passphrase-encrypted age files are not supported")
            }
            Self::ClientEncryptedVault => {
                write!(
                    f,
                    "Client-encrypted vaults cannot be unlocked on the server"
                )
            }
            Self::InvalidEncryptedFile(message) => {
                write!(f, "Invalid encrypted file: {message}")
            }
            Self::Io(error) => write!(f, "I/O error: {error}"),
            Self::Crypto(message) => write!(f, "Crypto error: {message}"),
            #[cfg(feature = "storage-json")]
            Self::Serialize(message) => write!(f, "Serialization error: {message}"),
        }
    }
}

impl std::error::Error for InboxError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for InboxError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}
