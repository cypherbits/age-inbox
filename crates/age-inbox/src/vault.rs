use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use age::x25519::{Identity, Recipient};
use rand::Rng;

use crate::config::{
    config_file_name, read_vault_config_file, VaultConfig, VaultMode, VaultPermissions,
};
use crate::content::encrypt_reader_to_writer;
use crate::crypto::derive_keys;
use crate::error::InboxError;
use crate::metadata::{encrypt_metadata_to_writer, FileMetadata};
use crate::paths::{
    canonical_vault_dir, is_valid_name, metadata_sidecar_for, prepare_subdir, resolve_vault_dir,
};

/// Result of creating a vault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateVaultResult {
    pub public_key: String,
}

/// Result of a completed upload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedUpload {
    pub relative_path: String,
    pub plaintext_size: u64,
}

/// Result of a completed encrypted upload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedEncryptedUpload {
    pub relative_path: String,
    pub ciphertext_size: u64,
}

struct Cleanup {
    paths: Vec<PathBuf>,
    armed: bool,
}

impl Cleanup {
    fn new(paths: Vec<PathBuf>) -> Self {
        Self { paths, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        for path in &self.paths {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn random_hex(bytes: usize) -> String {
    let mut random = vec![0u8; bytes];
    rand::rng().fill_bytes(&mut random);
    random.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Generates a random encrypted drop filename: `drop-<32 hex>.age`.
pub fn generate_drop_filename() -> String {
    format!("drop-{}.age", random_hex(16))
}

fn prepare_new_vault(vaults_dir: &Path, name: &str) -> Result<PathBuf, InboxError> {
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
    if !root.is_dir() {
        return Err(InboxError::VaultNotFound);
    }

    let vault_dir = root.join(name);
    // Fast fail before spending an Argon2 derivation on a duplicate name. The
    // exclusive create_dir remains the authoritative race check.
    match std::fs::symlink_metadata(&vault_dir) {
        Ok(_) => Err(InboxError::VaultExists),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(vault_dir),
        Err(error) => Err(InboxError::Io(error)),
    }
}

fn create_vault_directory(
    vault_dir: &Path,
    inbox_name: &str,
    public_key: &str,
    permissions: VaultPermissions,
    mode: VaultMode,
) -> Result<CreateVaultResult, InboxError> {
    let config = VaultConfig {
        public_key: public_key.to_string(),
        permissions,
        mode,
    };

    match std::fs::create_dir(vault_dir) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            return Err(InboxError::VaultExists)
        }
        Err(error) => return Err(InboxError::Io(error)),
    }

    let mut dir_cleanup = DirectoryCleanup {
        path: Some(vault_dir.to_path_buf()),
    };
    write_new_config(vault_dir, inbox_name, &config)?;
    dir_cleanup.path = None;
    Ok(CreateVaultResult {
        public_key: config.public_key,
    })
}

/// Creates a vault exclusively and writes its public configuration. Existing
/// directories are never overwritten.
pub fn create_vault(
    vaults_dir: &Path,
    name: &str,
    password: &str,
    permissions: VaultPermissions,
) -> Result<CreateVaultResult, InboxError> {
    let vault_dir = prepare_new_vault(vaults_dir, name)?;
    let keys = derive_keys(password, name)?;
    let public_key = keys.recipient.to_string();
    create_vault_directory(
        &vault_dir,
        name,
        &public_key,
        permissions,
        VaultMode::Server,
    )
}

/// Creates a client-encrypted vault from a classic age X25519 public recipient.
/// No private key or password is stored or derived on this host.
pub fn create_client_vault(
    vaults_dir: &Path,
    name: &str,
    public_key: &str,
    permissions: VaultPermissions,
) -> Result<CreateVaultResult, InboxError> {
    let recipient: Recipient = public_key
        .parse()
        .map_err(|error: &str| InboxError::InvalidRecipient(error.to_string()))?;
    let canonical = recipient.to_string();
    let vault_dir = prepare_new_vault(vaults_dir, name)?;
    create_vault_directory(&vault_dir, name, &canonical, permissions, VaultMode::Client)
}

struct DirectoryCleanup {
    path: Option<PathBuf>,
}

impl Drop for DirectoryCleanup {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            // Only removes an empty directory; never removes user files.
            let _ = std::fs::remove_dir(path);
        }
    }
}

fn write_new_config(
    vault_dir: &Path,
    inbox_name: &str,
    config: &VaultConfig,
) -> Result<(), InboxError> {
    let permissions_json = serde_json::to_string(&config.permissions)
        .map_err(|error| InboxError::Serialize(error.to_string()))?;
    let content = format!(
        "inbox-name: {}\nmode: {}\npublic-key: {}\npermissions: {}\n",
        inbox_name,
        config.mode.as_str(),
        config.public_key,
        permissions_json
    );
    let temp_path = vault_dir.join(format!(".inbox-age.config.tmp-{}", random_hex(8)));
    let mut cleanup = Cleanup::new(vec![temp_path.clone()]);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp_path)
        .map_err(InboxError::Io)?;
    file.write_all(content.as_bytes()).map_err(InboxError::Io)?;
    file.sync_all().map_err(InboxError::Io)?;
    drop(file);
    std::fs::rename(&temp_path, vault_dir.join(config_file_name())).map_err(InboxError::Io)?;
    cleanup.disarm();
    Ok(())
}

/// Verifies a password against an existing vault and returns its derived
/// identity. The library does not keep unlock state; the caller owns its
/// lifetime and zeroization.
pub fn unlock_vault(vaults_dir: &Path, name: &str, password: &str) -> Result<Identity, InboxError> {
    let vault_dir = resolve_vault_dir(vaults_dir, name)?;
    let config = read_vault_config_file(&vault_dir)?;
    if config.mode == VaultMode::Client {
        return Err(InboxError::ClientEncryptedVault);
    }
    let keys = derive_keys(password, name)?;
    if keys.recipient.to_string() != config.public_key {
        return Err(InboxError::InvalidPassword);
    }
    Ok(keys.identity)
}

struct StagingSlots {
    relative_dir: Option<String>,
    drop_name: String,
    final_payload: PathBuf,
    final_sidecar: PathBuf,
    payload_tmp: PathBuf,
    sidecar_tmp: PathBuf,
    payload_file: Option<File>,
    sidecar_file: Option<File>,
    cleanup: Cleanup,
}

impl StagingSlots {
    fn create(vault_dir: &Path, subdir: Option<&str>) -> Result<Self, InboxError> {
        let (target_dir, relative_dir) = prepare_subdir(vault_dir, subdir)?;
        for _ in 0..16 {
            let drop_name = generate_drop_filename();
            let final_payload = target_dir.join(&drop_name);
            let final_sidecar = metadata_sidecar_for(&final_payload)
                .ok_or_else(|| InboxError::InvalidMetadata("invalid generated filename".into()))?;
            if final_payload.exists() || final_sidecar.exists() {
                continue;
            }
            let payload_tmp = target_dir.join(format!("{drop_name}.tmp"));
            let sidecar_name = final_sidecar
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| InboxError::InvalidMetadata("invalid sidecar name".into()))?;
            let sidecar_tmp = target_dir.join(format!("{sidecar_name}.tmp"));

            let payload_file = match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&payload_tmp)
            {
                Ok(file) => file,
                Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(InboxError::Io(error)),
            };
            let sidecar_file = match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&sidecar_tmp)
            {
                Ok(file) => file,
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                    let _ = std::fs::remove_file(&payload_tmp);
                    continue;
                }
                Err(error) => {
                    let _ = std::fs::remove_file(&payload_tmp);
                    return Err(InboxError::Io(error));
                }
            };
            return Ok(Self {
                relative_dir,
                drop_name,
                final_payload,
                final_sidecar,
                payload_tmp: payload_tmp.clone(),
                sidecar_tmp: sidecar_tmp.clone(),
                payload_file: Some(payload_file),
                sidecar_file: Some(sidecar_file),
                cleanup: Cleanup::new(vec![payload_tmp, sidecar_tmp]),
            });
        }
        Err(InboxError::Io(std::io::Error::new(
            ErrorKind::AlreadyExists,
            "could not allocate a unique upload filename",
        )))
    }

    fn take_payload_file(&mut self) -> Result<File, InboxError> {
        self.payload_file
            .take()
            .ok_or_else(|| invalid_input("payload stream is unavailable"))
    }

    fn take_sidecar_file(&mut self) -> Result<File, InboxError> {
        self.sidecar_file
            .take()
            .ok_or_else(|| invalid_input("sidecar stream is unavailable"))
    }

    fn relative_path(&self) -> String {
        match &self.relative_dir {
            Some(dir) => format!("{dir}/{}", self.drop_name),
            None => self.drop_name.clone(),
        }
    }

    fn publish(&mut self) -> Result<(), InboxError> {
        publish_no_clobber(&self.sidecar_tmp, &self.final_sidecar)?;
        if let Err(error) = publish_no_clobber(&self.payload_tmp, &self.final_payload) {
            let _ = std::fs::remove_file(&self.final_sidecar);
            return Err(error);
        }
        self.cleanup.disarm();
        Ok(())
    }
}

fn invalid_input(message: &'static str) -> InboxError {
    InboxError::Io(std::io::Error::new(ErrorKind::InvalidInput, message))
}

/// An in-progress streaming upload. Payload and sidecar are written to
/// temporary files and published without replacing existing files. Dropping
/// an unfinished staging value removes its temporary files.
pub struct UploadStaging {
    recipient: Recipient,
    slots: StagingSlots,
    payload_written: bool,
    payload_size: u64,
}

impl UploadStaging {
    /// Prepares a new upload under the vault root or a validated subdirectory.
    pub fn create(
        vault_dir: &Path,
        subdir: Option<&str>,
        recipient: &Recipient,
    ) -> Result<Self, InboxError> {
        Ok(Self {
            recipient: recipient.clone(),
            slots: StagingSlots::create(vault_dir, subdir)?,
            payload_written: false,
            payload_size: 0,
        })
    }

    /// Streams and encrypts all payload bytes. Must be called exactly once.
    pub fn write_payload<R: Read + ?Sized>(&mut self, reader: &mut R) -> Result<u64, InboxError> {
        if self.payload_written {
            return Err(invalid_input("payload was already written"));
        }
        let file = self.slots.take_payload_file()?;
        let mut buffered = BufWriter::new(file);
        let written = encrypt_reader_to_writer(&self.recipient, reader, &mut buffered)?;
        buffered.flush().map_err(InboxError::Io)?;
        let file = buffered
            .into_inner()
            .map_err(|error| InboxError::Io(error.into_error()))?;
        file.sync_all().map_err(InboxError::Io)?;
        drop(file);
        self.payload_written = true;
        self.payload_size = written;
        Ok(written)
    }

    /// Encrypts metadata and publishes the sidecar first, then the payload.
    /// A failed publication removes the sidecar created by this operation and
    /// leaves any pre-existing files untouched.
    pub fn finish(mut self, metadata: &FileMetadata) -> Result<PublishedUpload, InboxError> {
        if !self.payload_written {
            return Err(invalid_input("payload was not written before publishing"));
        }
        let sidecar_file = self.slots.take_sidecar_file()?;
        let mut buffered = BufWriter::new(sidecar_file);
        encrypt_metadata_to_writer(&self.recipient, metadata, &mut buffered)?;
        buffered.flush().map_err(InboxError::Io)?;
        let sidecar_file = buffered
            .into_inner()
            .map_err(|error| InboxError::Io(error.into_error()))?;
        sidecar_file.sync_all().map_err(InboxError::Io)?;
        drop(sidecar_file);

        self.slots.publish()?;
        Ok(PublishedUpload {
            relative_path: self.slots.relative_path(),
            plaintext_size: self.payload_size,
        })
    }
}

/// An in-progress upload of client-encrypted age files. Both parts are stored
/// unchanged after validating their age headers, then published sidecar-first
/// without replacing existing files.
pub struct EncryptedUploadStaging {
    slots: StagingSlots,
    payload_written: bool,
    metadata_written: bool,
    payload_size: u64,
}

impl EncryptedUploadStaging {
    /// Prepares a new encrypted upload under the vault root or a validated subdirectory.
    pub fn create(vault_dir: &Path, subdir: Option<&str>) -> Result<Self, InboxError> {
        Ok(Self {
            slots: StagingSlots::create(vault_dir, subdir)?,
            payload_written: false,
            metadata_written: false,
            payload_size: 0,
        })
    }

    /// Streams the encrypted payload unchanged into its temporary file.
    pub fn write_payload<R: Read + ?Sized>(&mut self, reader: &mut R) -> Result<u64, InboxError> {
        if self.payload_written {
            return Err(invalid_input("payload was already written"));
        }
        let file = self.slots.take_payload_file()?;
        let written = copy_raw_file(file, reader)?;
        self.payload_written = true;
        self.payload_size = written;
        Ok(written)
    }

    /// Streams the encrypted metadata sidecar unchanged into its temporary file.
    pub fn write_metadata<R: Read + ?Sized>(&mut self, reader: &mut R) -> Result<u64, InboxError> {
        if self.metadata_written {
            return Err(invalid_input("metadata was already written"));
        }
        let file = self.slots.take_sidecar_file()?;
        let written = copy_raw_file(file, reader)?;
        self.metadata_written = true;
        Ok(written)
    }

    /// Validates both age headers and publishes the sidecar first, then the
    /// payload. Validation failure or publication failure publishes nothing.
    pub fn finish(mut self) -> Result<PublishedEncryptedUpload, InboxError> {
        if !self.payload_written || !self.metadata_written {
            return Err(invalid_input(
                "payload and metadata must be written before publishing",
            ));
        }
        validate_client_age_file(&self.slots.payload_tmp)?;
        validate_client_age_file(&self.slots.sidecar_tmp)?;
        self.slots.publish()?;
        Ok(PublishedEncryptedUpload {
            relative_path: self.slots.relative_path(),
            ciphertext_size: self.payload_size,
        })
    }
}

fn copy_raw_file<R: Read + ?Sized>(file: File, reader: &mut R) -> Result<u64, InboxError> {
    let mut buffered = BufWriter::new(file);
    let written = std::io::copy(reader, &mut buffered).map_err(InboxError::Io)?;
    buffered.flush().map_err(InboxError::Io)?;
    let file = buffered
        .into_inner()
        .map_err(|error| InboxError::Io(error.into_error()))?;
    file.sync_all().map_err(InboxError::Io)?;
    drop(file);
    Ok(written)
}

const MAX_CLIENT_AGE_INSPECTION_BYTES: u64 = 64 * 1024;

/// Accepts a valid binary age v1 file intended for an X25519 recipient. This
/// validates structure and recipient type only; without a private key the
/// server cannot prove the file is decryptable by a specific recipient. The
/// parser may read only the bounded header/nonce prefix, never the whole file.
fn validate_client_age_file(path: &Path) -> Result<(), InboxError> {
    let file = File::open(path).map_err(InboxError::Io)?;
    let bounded = file.take(MAX_CLIENT_AGE_INSPECTION_BYTES);
    let decryptor = age::Decryptor::new_buffered(BufReader::new(bounded)).map_err(|error| {
        InboxError::InvalidEncryptedFile(format!("invalid age header: {error}"))
    })?;
    if decryptor.is_scrypt() {
        return Err(InboxError::InvalidEncryptedFile(
            "passphrase-encrypted age files are not allowed".to_string(),
        ));
    }
    if !decryptor
        .has_recipient_stanza_tag("X25519")
        .unwrap_or(false)
    {
        return Err(InboxError::InvalidEncryptedFile(
            "missing X25519 recipient stanza".to_string(),
        ));
    }
    Ok(())
}

fn publish_no_clobber(temp: &Path, destination: &Path) -> Result<(), InboxError> {
    std::fs::hard_link(temp, destination).map_err(InboxError::Io)?;
    if let Err(error) = std::fs::remove_file(temp) {
        let _ = std::fs::remove_file(destination);
        return Err(InboxError::Io(error));
    }
    Ok(())
}

/// Convenience wrapper that streams one payload and publishes its metadata.
pub fn publish_upload<R: Read + ?Sized>(
    vault_dir: &Path,
    subdir: Option<&str>,
    recipient: &Recipient,
    metadata: &FileMetadata,
    reader: &mut R,
) -> Result<PublishedUpload, InboxError> {
    let mut staging = UploadStaging::create(vault_dir, subdir, recipient)?;
    staging.write_payload(reader)?;
    staging.finish(metadata)
}

/// Convenience wrapper that stores one client-encrypted payload and sidecar.
pub fn publish_encrypted_upload<P: Read + ?Sized, M: Read + ?Sized>(
    vault_dir: &Path,
    subdir: Option<&str>,
    payload: &mut P,
    metadata: &mut M,
) -> Result<PublishedEncryptedUpload, InboxError> {
    let mut staging = EncryptedUploadStaging::create(vault_dir, subdir)?;
    staging.write_payload(payload)?;
    staging.write_metadata(metadata)?;
    staging.finish()
}

/// Ensures a relative subdirectory exists safely, returning its canonical path.
pub fn ensure_subdir(vault_dir: &Path, subdir: &str) -> Result<PathBuf, InboxError> {
    prepare_subdir(vault_dir, Some(subdir)).map(|(path, _)| path)
}

/// Returns a canonical vault directory for an already-validated path.
pub fn vault_directory(vault_dir: &Path) -> Result<PathBuf, InboxError> {
    canonical_vault_dir(vault_dir)
}
