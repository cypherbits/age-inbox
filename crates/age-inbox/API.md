# `age-inbox` Library API

Synchronous Rust library for deterministic age vault identities, safe vault storage, streaming
encryption/decryption and seekable plaintext ranges. It has no HTTP or Tokio dependency. The
server crate is one caller; see [`../../docs/SPECIFICATION.md`](../../docs/SPECIFICATION.md) and
[`../../docs/ARCHITECTURE.md`](../../docs/ARCHITECTURE.md).

```toml
[dependencies]
age-inbox = { path = "crates/age-inbox" }
```

Default feature `storage-json` enables configuration, metadata, storage and vault helpers.
With `default-features = false`, only `crypto` and `content` plus errors/paths are available.

## Conventions

- Vault operations are synchronous and use `std::io` / `std::fs`; run CPU/disk work on a blocking
  thread from async applications.
- Password inputs are borrowed `&str`; callers should wrap owned password buffers in
  `zeroize::Zeroizing` where possible. Derived key bytes/strings are zeroized internally.
- No stateful unlock session is provided. `vault::unlock_vault` verifies a password and returns
  the identity; the caller owns its lifetime and storage.
- All public functions return `Result<_, InboxError>` and never panic on user input.

## `crypto`

```rust
pub struct Keys { pub identity: age::x25519::Identity, pub recipient: age::x25519::Recipient }
pub fn vault_name_salt(vault_name: &str) -> [u8; 16];
pub fn derive_keys(password: &str, vault_name: &str) -> Result<Keys, InboxError>;
```

Explicit Argon2id parameters are public constants `ARGON2_MEMORY_KIB = 19456`,
`ARGON2_ITERATIONS = 2`, `ARGON2_PARALLELISM = 1`. Salt/encoding rules are normative in the
specification; changing them breaks existing vaults.

## `content`

```rust
pub const MAX_METADATA_BYTES: usize = 256 * 1024;

pub fn encrypt_reader_to_writer<R: Read + ?Sized, W: Write + ?Sized>(
    recipient: &age::x25519::Recipient, reader: &mut R, writer: &mut W,
) -> Result<u64, InboxError>;
pub fn decrypt_age_file_to_writer<W: Write + ?Sized>(
    identity: &age::x25519::Identity, encrypted_path: &Path, writer: &mut W,
) -> Result<u64, InboxError>;
pub fn decrypt_age_file_range_to_writer<W: Write + ?Sized>(
    identity: &age::x25519::Identity, encrypted_path: &Path, writer: &mut W,
    start: u64, end: u64,
) -> Result<u64, InboxError>;

pub struct DecryptedFile<R: Read + Seek> { /* ... */ }
impl<R: Read + Seek> DecryptedFile<R> {
    pub fn new(source: R, identity: &age::x25519::Identity) -> Result<Self, InboxError>;
    pub fn plaintext_len(&mut self) -> Result<u64, InboxError>;
    pub fn copy_all<W: Write + ?Sized>(&mut self, writer: &mut W) -> Result<u64, InboxError>;
    pub fn read_exact_range<W: Write + ?Sized>(
        &mut self, start: u64, end: u64, writer: &mut W,
    ) -> Result<u64, InboxError>;
    pub fn read_all_limited(&mut self, limit: usize) -> Result<Vec<u8>, InboxError>;
}
impl DecryptedFile<File> {
    pub fn open(encrypted_path: &Path, identity: &age::x25519::Identity) -> Result<Self, InboxError>;
}
```

- Binary age input only; no ASCII armor wrapper. Passphrase/scrypt age files are rejected with
  `InboxError::UnsupportedPassphrase`.
- `plaintext_len` authenticates the final age chunk. `read_exact_range` validates inclusive
  plaintext bounds, seeks the ciphertext reader to the containing chunk, decrypts only intersecting
  chunks and errors on premature EOF. Full `copy_all` authenticates every chunk.
- `read_all_limited` reads small metadata plaintext and rejects inputs larger than `limit`.

## `config` (`storage-json`)

```rust
pub enum VaultMode { Server, Client }
pub struct VaultPermissions { /* seven bool flags; Default: subfolders=false, others=true */ }
pub struct VaultConfig { pub public_key: String, pub permissions: VaultPermissions, pub mode: VaultMode }
pub fn parse_vault_config(content: &str) -> Result<VaultConfig, InboxError>;
pub fn read_vault_config_file(vault_dir: &Path) -> Result<VaultConfig, InboxError>;
```

`mode` is parsed from `mode: server` or `mode: client`; when absent it defaults to `Server` for
backward compatibility. Duplicate or unknown values are `InvalidConfig`. `public-key` is parsed
and canonicalized as classic X25519. All seven permission fields are
required; missing permissions yield `InboxError::MissingPermissions`, malformed/partial/unknown
fields yield `InvalidConfig`. Historical `allow-subfolders` lines are accepted only alongside
complete permissions and when consistent. Readers never rewrite configuration.

## `paths` and `storage` (`storage-json`)

```rust
pub fn is_valid_name(name: &str) -> bool;
pub fn is_valid_subpath(path: &str) -> bool;
pub fn metadata_sidecar_for(path: &Path) -> Option<PathBuf>;
pub fn resolve_vault_dir(vaults_dir: &Path, name: &str) -> Result<PathBuf, InboxError>;
pub fn resolve_existing_file(vault_dir: &Path, relative_path: &str) -> Result<PathBuf, InboxError>;

pub struct VaultRoot { /* canonical validated vault directory */ }
pub struct ResolvedPayload { pub path: PathBuf, pub ciphertext_size: u64 }
impl VaultRoot {
    pub fn open(vault_dir: &Path) -> Result<Self, InboxError>;
    pub fn list_payloads(&self) -> Result<Vec<String>, InboxError>;
    pub fn resolve_payload(&self, relative_path: &str) -> Result<ResolvedPayload, InboxError>;
    pub fn resolve_sidecar(&self, payload_path: &Path) -> Result<Option<PathBuf>, InboxError>;
}

pub fn list_payloads(vault_dir: &Path) -> Result<Vec<String>, InboxError>;
pub fn resolve_payload(vault_dir: &Path, relative_path: &str) -> Result<PathBuf, InboxError>;
pub fn resolve_sidecar(vault_dir: &Path, payload_path: &Path) -> Result<Option<PathBuf>, InboxError>;
pub fn delete_payload(vault_dir: &Path, relative_path: &str) -> Result<(), InboxError>;
pub fn ciphertext_size(payload_path: &Path) -> Result<u64, InboxError>;
```

Names/segments use portable Windows+Unix rules; relative paths reject hidden segments starting
with `.` because listings skip dotfiles. Existing paths and sidecars are canonicalized inside the
vault root; symlinks are rejected. Sidecar naming strips exactly one final `.age` suffix.
`delete_payload` accepts only payload names and removes the adjacent sidecar. `VaultRoot` validates
and canonicalizes the root once for multi-entry operations; `resolve_payload` returns the ciphertext
size observed while checking that the resolved target is a regular file.

## `metadata` (`storage-json`)

```rust
pub struct FileMetadata {
    pub filename: Option<String>,
    pub origin: Option<String>,
    pub filesize: Option<u64>, // plaintext bytes recorded at upload; optional in old sidecars
    pub extended: HashMap<String, serde_json::Value>,
}
pub fn validate_metadata(metadata: &FileMetadata) -> Result<(), InboxError>;
pub fn serialize_metadata(metadata: &FileMetadata) -> Result<Vec<u8>, InboxError>;
pub fn parse_metadata(bytes: &[u8]) -> Result<FileMetadata, InboxError>;
pub fn encrypt_metadata_to_writer<W: Write + ?Sized>(
    recipient: &age::x25519::Recipient, metadata: &FileMetadata, writer: &mut W,
) -> Result<usize, InboxError>;
pub fn encrypt_metadata_file(
    recipient: &age::x25519::Recipient, metadata: &FileMetadata, output_path: &Path,
) -> Result<usize, InboxError>;
pub fn decrypt_metadata_from_reader<R: Read + Seek>(
    identity: &age::x25519::Identity, source: R,
) -> Result<FileMetadata, InboxError>;
pub fn decrypt_metadata_file(
    identity: &age::x25519::Identity, encrypted_path: &Path,
) -> Result<FileMetadata, InboxError>;
```

Reserved extended keys (`filename`, `origin`, `filesize`), empty/control-containing filenames and
serialized metadata over 256 KiB are rejected. Reading sidecars enforces the same plaintext bound.

## `vault` (`storage-json`)

```rust
pub struct CreateVaultResult { pub public_key: String }
pub struct PublishedUpload { pub relative_path: String, pub plaintext_size: u64 }
pub struct PublishedEncryptedUpload { pub relative_path: String, pub ciphertext_size: u64 }

pub fn create_vault(
    vaults_dir: &Path, name: &str, password: &str, permissions: VaultPermissions,
) -> Result<CreateVaultResult, InboxError>;
pub fn create_client_vault(
    vaults_dir: &Path, name: &str, public_key: &str, permissions: VaultPermissions,
) -> Result<CreateVaultResult, InboxError>;
pub fn unlock_vault(vaults_dir: &Path, name: &str, password: &str) -> Result<Identity, InboxError>;
pub fn generate_drop_filename() -> String;
pub fn publish_upload<R: Read + ?Sized>(
    vault_dir: &Path, subdir: Option<&str>, recipient: &Recipient,
    metadata: &FileMetadata, reader: &mut R,
) -> Result<PublishedUpload, InboxError>;
pub fn publish_encrypted_upload<P: Read + ?Sized, M: Read + ?Sized>(
    vault_dir: &Path, subdir: Option<&str>, payload: &mut P, metadata: &mut M,
) -> Result<PublishedEncryptedUpload, InboxError>;

pub struct UploadStaging { /* ... */ }
impl UploadStaging {
    pub fn create(vault_dir: &Path, subdir: Option<&str>, recipient: &Recipient)
        -> Result<Self, InboxError>;
    pub fn write_payload<R: Read + ?Sized>(&mut self, reader: &mut R)
        -> Result<u64, InboxError>;
    pub fn finish(self, metadata: &FileMetadata) -> Result<PublishedUpload, InboxError>;
}

pub struct EncryptedUploadStaging { /* ... */ }
impl EncryptedUploadStaging {
    pub fn create(vault_dir: &Path, subdir: Option<&str>) -> Result<Self, InboxError>;
    pub fn write_payload<R: Read + ?Sized>(&mut self, reader: &mut R)
        -> Result<u64, InboxError>;
    pub fn write_metadata<R: Read + ?Sized>(&mut self, reader: &mut R)
        -> Result<u64, InboxError>;
    pub fn finish(self) -> Result<PublishedEncryptedUpload, InboxError>;
}
```

- `create_vault` derives keys, creates the directory exclusively and writes config with
  `mode: server` for a new vault; concurrent creation has a single winner.
- `create_client_vault` parses and canonicalizes a classic age X25519 public recipient, does not
  derive or store a private key, and writes config with `mode: client`. Invalid recipients return
  `InvalidRecipient`.
- `unlock_vault` resolves the vault, validates config, rejects client-mode vaults with
  `ClientEncryptedVault`, derives keys for server-mode vaults and checks the public recipient. It
  does not cache identity or check HTTP permission flags.
- `UploadStaging` keeps encrypted payload and sidecar in temporary files, syncs them, publishes
  sidecar first and payload second without overwriting existing files, and rolls back its own
  partial publication on failure. Dropping an unfinished staging removes temporary files.
  `publish_upload` is the one-shot convenience wrapper.
- `EncryptedUploadStaging` streams already-encrypted payload and metadata bytes unchanged into
  temporary files, syncs them, and before publication validates each as a binary age v1 file with
  an X25519 recipient stanza and no scrypt (`InvalidEncryptedFile` on failure). Header validation
  inspects at most the first 64 KiB of each file, independent of payload size. `finish` publishes
  sidecar-first with the same rollback/no-clobber rules. `publish_encrypted_upload` is the one-shot
  convenience wrapper. The header check cannot prove decryptability by a specific recipient.

## Errors

`InboxError` covers `InvalidName`, `InvalidSubpath`, `InvalidPayloadPath`, `VaultExists`,
`VaultNotFound`, `VaultConfigMissing`, `InvalidConfig(String)`, `MissingPermissions`,
`InvalidRecipient(String)`, `InvalidPassword`, `FileNotFound`, `InvalidMetadata(String)`,
`MetadataTooLarge { limit }`, `InvalidRange`, `UnexpectedEof { expected, actual }`,
`UnsupportedPassphrase`, `ClientEncryptedVault`, `InvalidEncryptedFile(String)`, `Io(std::io::Error)`,
`Crypto(String)` and (with `storage-json`) `Serialize(String)`.

## Example

```rust
use age_inbox::config::VaultPermissions;
use age_inbox::content::DecryptedFile;
use age_inbox::metadata::FileMetadata;
use age_inbox::vault::{create_vault, publish_upload, unlock_vault};

fn main() -> Result<(), age_inbox::InboxError> {
    let root = std::path::Path::new("./vaults");
    std::fs::create_dir_all(root)?;
    let created = create_vault(root, "demo", "a strong password", VaultPermissions::default())?;
    let recipient = created.public_key.parse().expect("generated key parses");
    let payload = b"hello streaming inbox";
    let metadata = FileMetadata {
        filename: Some("hello.txt".into()),
        filesize: Some(payload.len() as u64),
        ..Default::default()
    };
    let uploaded = publish_upload(
        &root.join("demo"), Some("docs"), &recipient, &metadata, &mut &payload[..],
    )?;
    let identity = unlock_vault(root, "demo", "a strong password")?;
    let mut file = DecryptedFile::open(&root.join("demo").join(&uploaded.relative_path), &identity)?;
    let mut out = Vec::new();
    file.read_exact_range(0, 4, &mut out)?;
    assert_eq!(out, b"hello");
    Ok(())
}
```
