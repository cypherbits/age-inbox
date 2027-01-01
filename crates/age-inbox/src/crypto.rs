use age::x25519::{Identity, Recipient};
use argon2::{Algorithm, Argon2, Params, Version};
use bech32::{Bech32, Hrp};
use std::str::FromStr;
use zeroize::Zeroizing;

use crate::error::InboxError;

/// Size of the vault-name-derived salt in bytes.
pub const SALT_LEN: usize = 16;
/// Size of the derived X25519 secret key in bytes.
pub const KEY_LEN: usize = 32;

/// Explicit Argon2id parameters used for every vault identity. Changing any
/// of these values changes existing vault keys and breaks compatibility.
pub const ARGON2_MEMORY_KIB: u32 = 19 * 1024;
pub const ARGON2_ITERATIONS: u32 = 2;
pub const ARGON2_PARALLELISM: u32 = 1;

const IDENTITY_HRP: &str = "age-secret-key-";

/// A derived age X25519 keypair.
pub struct Keys {
    pub identity: Identity,
    pub recipient: Recipient,
}

/// Derives the deterministic age X25519 keypair from a password and vault
/// name. The name is key-derivation context, not a label: changing either
/// argument produces a different keypair.
pub fn derive_keys(password: &str, vault_name: &str) -> Result<Keys, InboxError> {
    let salt = vault_name_salt(vault_name);

    let params = Params::new(
        ARGON2_MEMORY_KIB,
        ARGON2_ITERATIONS,
        ARGON2_PARALLELISM,
        Some(KEY_LEN),
    )
    .map_err(|error| InboxError::Crypto(format!("invalid Argon2 parameters: {error}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut key_bytes = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(password.as_bytes(), &salt, key_bytes.as_mut())
        .map_err(|error| InboxError::Crypto(format!("Argon2 derivation failed: {error}")))?;

    let hrp = Hrp::parse(IDENTITY_HRP)
        .map_err(|error| InboxError::Crypto(format!("invalid Bech32 prefix: {error}")))?;
    let encoded = Zeroizing::new(
        bech32::encode_upper::<Bech32>(hrp, key_bytes.as_ref())
            .map_err(|error| InboxError::Crypto(format!("Bech32 encoding failed: {error}")))?,
    );
    let identity = Identity::from_str(&encoded)
        .map_err(|error| InboxError::Crypto(format!("invalid derived identity: {error}")))?;
    let recipient = identity.to_public();

    Ok(Keys {
        identity,
        recipient,
    })
}

/// Builds the historical 16-byte salt from a vault name: the first 16 UTF-8
/// bytes are copied, and short names are padded with `i ^ 0xAA`.
pub fn vault_name_salt(vault_name: &str) -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    let name_bytes = vault_name.as_bytes();
    for (index, byte) in name_bytes.iter().take(SALT_LEN).enumerate() {
        salt[index] = *byte;
    }
    for (index, byte) in salt
        .iter_mut()
        .enumerate()
        .skip(name_bytes.len().min(SALT_LEN))
    {
        *byte = (index as u8) ^ 0xAA;
    }
    salt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn salt_pads_short_names_and_truncates_long_names() {
        assert_eq!(
            vault_name_salt("a"),
            [
                b'a', 0xAB, 0xA8, 0xA9, 0xAE, 0xAF, 0xAC, 0xAD, 0xA2, 0xA3, 0xA0, 0xA1, 0xA6, 0xA7,
                0xA4, 0xA5
            ]
        );
        let long = vault_name_salt("0123456789abcdef-ignored");
        assert_eq!(&long, b"0123456789abcdef");
        assert_eq!(
            vault_name_salt(""),
            [
                0xAA, 0xAB, 0xA8, 0xA9, 0xAE, 0xAF, 0xAC, 0xAD, 0xA2, 0xA3, 0xA0, 0xA1, 0xA6, 0xA7,
                0xA4, 0xA5
            ]
        );
    }
}
