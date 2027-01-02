# Age Inbox Specification

> Related: [`CRYPTO_MODEL.md`](CRYPTO_MODEL.md) · [`ARCHITECTURE.md`](ARCHITECTURE.md) ·
> [`PROTOCOL.md`](PROTOCOL.md) · [`API.md`](API.md) · [`openapi.yaml`](openapi.yaml)

## 1. Purpose and scope

Age Inbox is a secure drop-off model built on the **age** file-encryption format. Many parties may
write encrypted files into a named vault; only a party that knows the vault password can reconstruct
the private identity and read them.

The system does not define a new cryptographic format. It defines:

- deterministic vault identity from a user password and vault name;
- a storage layout for encrypted payloads, encrypted metadata sidecars and vault configuration;
- safe publication, validation and deletion rules for that storage;
- optional HTTP bindings with explicit permission and unlock semantics.

Three deliverables are kept separate:

| Deliverable | Location | Responsibility |
|---|---|---|
| Specification | this document set | Normative data model, compatibility and security properties. |
| Library | `crates/age-inbox` | Synchronous Rust API for identities, storage, streaming encryption/decryption and ranges. No HTTP or async runtime. |
| Server | `crates/age-inbox-server` | Axum HTTP API, OpenAPI contract, process-wide unlock state, permissions, multipart, CORS, TLS and body limits. |

The HTTP contract is defined normatively by [`openapi.yaml`](openapi.yaml), not by this document.

## 2. Design goals

- Confidentiality at rest for payload and metadata using age X25519 recipients.
- No plaintext private key, password verifier or password hash stored on disk.
- Bounded-memory streaming for uploads and full downloads.
- Partial downloads that authenticate the final chunk for sizing and decrypt only chunks
  intersecting a requested range.
- Operational simplicity: uploaders need only reachability, not key material, when the server
  encrypts on their behalf.
- Strict, fail-closed permission handling and portable path validation.

Each vault is configured for one mode. In `server` mode the server encrypts plaintext uploads and
may derive the identity from a password to decrypt. In `client` mode the vault stores only
client-encrypted age files for a registered public recipient and never unlocks or decrypts.

## 3. Cryptographic identity

### 3.1 Server-mode derivation parameters (normative)

A server-mode vault identity is derived deterministically from `(password, vault_name)`:

1. Build a 16-byte salt from the UTF-8 bytes of `vault_name`:
   - copy the first `min(len, 16)` bytes into the salt;
   - for each salt index `i` from `min(len, 16)` to `15`, set `salt[i] = i ^ 0xAA`.
   - Only the first 16 bytes of the name influence the salt. Longer names sharing the first 16
     bytes derive the same identity for the same password.
2. Derive 32 bytes with **Argon2id**, version `0x13`:
   - memory cost `m = 19 * 1024` KiB (19 MiB);
   - time cost `t = 2`;
   - parallelism `p = 1`;
   - output length 32 bytes;
   - no associated data or key id.
3. Encode the 32 bytes as uppercase Bech32 with HRP `age-secret-key-` (rendered as
   `AGE-SECRET-KEY-...`) and parse the result as an `age::x25519::Identity`.
4. Derive the public recipient with `identity.to_public()`.

These values are explicit in code; they are not implicitly inherited from a dependency default.
They reproduce the keys produced by Age Inbox 0.1.0 (`age` 0.11.3, `argon2` 0.5 defaults).
Compatibility is verified by fixed recipient vectors and by a vault fixture created with the
previous implementation.

### 3.2 Client-mode identity

A client-mode vault stores a standard classic age X25519 recipient (`age1...`) supplied at
creation. The owner generates and keeps the matching identity outside the server with standard age
tooling. The recipient is not derived from the vault name or a password. The server stores no
private key and has no identity to unlock.

### 3.3 Consequences and invariants

- In server mode, same password + same vault name => same X25519 keypair.
- In server mode, changing either input => a different keypair; renaming a vault makes its
  ciphertext unreadable.
- Vault names are key-derivation context in server mode, not arbitrary labels.
- The password is never persisted. In server mode, changing a password is a new vault and requires
  re-uploading. Client-mode keys come from standard age tooling and are independent of the vault
  name and password.
- Classic X25519 is the vault format. New post-quantum age recipient types are not part of this
  version. The `age` crate's `legacy` feature is enabled intentionally for classic X25519.
- Secret key bytes and encoded secret strings use zeroizing buffers. Callers should wrap password
  buffers in `zeroize::Zeroizing` where practical; the library cannot wipe borrowed `&str` inputs.
- The library does not maintain unlock sessions.

## 4. On-disk model

A vault is `<vaults_dir>/<vault_name>/`. Vault names and relative paths are validated as portable
single path components/segments (see §5).

```
<vault>/
├── .inbox-age.config
├── drop-<32 lowercase hex>.age
├── drop-<32 lowercase hex>.meta.age
└── <subfolder>/...
```

### 4.1 Vault configuration

`.inbox-age.config` is line-oriented UTF-8 text:

```
inbox-name: <name>                # informational; not used for derivation
mode: server|client               # optional; omitted means server
public-key: age1...               # required, validated classic X25519 recipient
permissions: {"allow_subfolders":false,"allow_upload":true,"allow_download":true,"allow_list":true,"allow_delete":true,"allow_metadata":true,"allow_lock_unlock":true}
```

Rules:

- `mode` is optional; absence means `server` for backward compatibility. Duplicate or unknown mode
  values are errors.
- `public-key` is required, validated and canonicalized. Duplicate or unknown fields are errors.
- `permissions` is **mandatory** and must contain all seven booleans with no unknown fields.
- Missing or malformed permissions fail closed. Defaults are never substituted on read.
- The historical `allow-subfolders: true|false` line is tolerated when complete `permissions` are
  present and agree with `permissions.allow_subfolders`.
- Configurations written before permissions existed (missing `permissions`) are reported as
  `MissingPermissions`; the operator must add explicit permissions to `.inbox-age.config`.
  Configuration files are never rewritten automatically. Payloads and keys are untouched.
- `allow_subfolders` defaults to `false`; all other flags default to `true` only when creating a
  new vault without explicit overrides.

### 4.2 Payload and metadata sidecar

- An encrypted payload name ends in `.age` and not `.meta.age`.
- Its metadata sidecar is obtained by replacing the final `.age` suffix with `.meta.age`
  (exactly one suffix removed). A sidecar has no sidecar itself.
- Payload and sidecar are independent age files encrypted to the same vault recipient. The age
  format does not bind the two files cryptographically; storage associates them by filename.
- Payload content is standard binary age output (no ASCII armor). Encrypting or decrypting with
  armor wrappers is not part of this format.
- Metadata sidecar plaintext is UTF-8 JSON: `filename` (nullable string), `origin` (nullable
  string), `filesize` (optional non-negative integer recorded at upload) and flattened extended
  fields. JSON produced by older versions without `filesize` is valid.
- `filesize` in a sidecar is the **plaintext** byte count. Readers treat it as optional metadata;
  decryption and Range sizing never depend on it.
- Extended metadata cannot replace reserved keys `filename`, `origin` or `filesize`.
- The v2 HTTP metadata representation returns custom extended metadata inside a nested `extended` object; it is never flattened next to server-defined fields such as `plaintext_size` and `ciphertext_size`, which prevents duplicate or spoofed size keys. v1 preserves its legacy flattened shape.
- Serialized plaintext metadata is limited to **256 KiB** on write and read. Exceeding the limit
  is an error. Server-mode HTTP uploads accept at most 1024 non-file fields and 512 KiB of
  cumulative metadata input (field names and values) in addition to the 64 KiB per-field limit.
  In client mode the server does not parse sidecar plaintext and bounds the encrypted sidecar to
  320 KiB (256 KiB plus age overhead).
- In client-mode vaults, uploaded payload and sidecar are stored byte-for-byte unchanged. Each is
  validated only as a binary age v1 file with an X25519 recipient stanza and without scrypt. The
  inspection reads at most the first 64 KiB of each file and does not bound accepted payload size.
  The server can check structure and recipient type but not that the file decrypts under the
  vault's specific recipient.

### 4.3 Publication and incomplete deposits

Uploads are staged in temporary files next to their destination (`*.tmp`), never exposed as
payloads:

1. Stream and encrypt payload into a temporary file, finalizing and synchronizing it.
2. Serialize, encrypt, finalize and synchronize the sidecar temporary file.
3. Publish the sidecar to its final `.meta.age` name, then publish the payload to its final `.age`
   name, in both cases without overwriting an existing file.
4. If publishing the payload fails, remove the sidecar published by this operation and leave any
   pre-existing files untouched. Temporary files are removed on error or when an unfinished
   staging value is dropped.

Publication is not a filesystem transaction across two files. A process or host crash between
the two publish steps can leave a sidecar without a payload; such an orphan carries no payload and
is never treated as a complete deposit. A payload without a sidecar is incomplete and skipped by
listing endpoints. External writers producing both files must follow the same naming and metadata
rules. Server-mode uploads via HTTP accept plaintext multipart input; client-mode uploads via HTTP
accept only pre-encrypted payload and sidecar parts, which are validated and published through the
same staging rules.

## 5. Names, paths and file operations

Names are portable across Windows and Unix: a valid name/segment is non-empty, is not `.` or `..`,
has no trailing dot or space, contains no control characters or `< > : " / \ | ? *`, and is not a
Windows reserved device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, including
names with extensions). Unicode is permitted.

- A vault name is one such component inside `vaults_dir`; it must name a real directory, not a
  symlink.
- Relative file/subfolder paths use `/` separators and contain no empty, `.`, `..` or hidden
  (dot-prefixed) segments.
- Existing payloads and sidecars are canonicalized and must remain inside the canonical vault
  directory. Symlinks escaping the vault (or any symlink payload) are rejected.
- Only payload names are valid targets for download, metadata, owner delete and raw delete.
  Deleting a payload removes its adjacent sidecar when present.
- Listing returns regular `.age` payloads recursively in deterministic sorted order, skipping
  dotfiles, symlinks and non-payload files. Legacy payloads with now non-portable or hidden path
  segments are skipped in listings instead of failing the whole listing; direct access to them
  remains rejected. Listing endpoints skip payloads without an existing sidecar; the unlocked
  listing also skips undecryptable sidecars.

## 6. Write and read semantics

### 6.1 Write

In server mode, an upload receives a recipient from vault configuration, one payload byte stream
and metadata. The server generates `drop-<32 hex>.age`; the client's filename travels only in
encrypted metadata. Exactly one `file` multipart part is accepted. Unknown named fields become
extended string metadata. The uploader supplies no key material when using the HTTP server.

In client mode, an upload receives one pre-encrypted payload and one pre-encrypted metadata sidecar
as binary multipart parts. The server stores both unchanged under generated `drop-...` names after
validating their age v1 headers and the 320 KiB sidecar limit; no password, private key or
decrypted metadata is needed. Uploaders encrypt using the vault's configured public recipient.

### 6.2 Read and authentication

- The library receives a derived X25519 identity from the caller.
- Full decryption streams age STREAM chunks (64 KiB plaintext) and authenticates every chunk;
  truncated or corrupted streams fail.
- For a ranged decryption, seeking moves over the **ciphertext** source. Determining total
  plaintext length authenticates the final age chunk; a range decrypts only chunks intersecting
  the requested range plus the final chunk. Omitted chunks are not authenticated by that
  operation. Seeking applies to binary age input directly; armor wrappers are not used.
- The library's `DecryptedFile` implements these operations over generic `Read + Seek` sources;
  files are wrapped with a small header buffer. Range bounds are validated and short reads are
  reported as errors.

## 7. Access model and HTTP profile

The HTTP server re-reads mode and permissions on every request. Server-mode vaults use an unlock
state that is **process-wide and per vault**, not per client:

- `unlock` verifies the password by re-deriving the identity and stores it in memory for the
  configured window (one hour default).
- Any client reaching the server can perform allowed unlocked operations during that window.
  There is no session token or per-client isolation.
- `lock` removes the entry for all clients. Expired entries are rejected by every unlocked
  operation (including delete) and evicted lazily and by a background reaper.
- Wrong password is rejected. Lock/unlock and each operation respect their permission flags.
- Raw endpoints require no unlock and remain governed by their permission flags, including
  `allow_delete`. Networks exposing raw delete accept unauthenticated deletion by design.
- Client-mode vaults reject unlock/lock, decrypted reads, owner delete and plaintext uploads in
  both API versions. They accept only encrypted uploads and expose raw endpoints according to
  permissions; the server never holds a vault identity for them.
- When `allow_metadata` is disabled, the v2 contract does not expose original filename/origin via
  list or download. The legacy v1 routes preserve their historical response shapes.
- The server encrypts plaintext received over HTTP only in server mode. Server mode is not
  end-to-end encryption and does not authenticate uploaders. Use TLS when the network is untrusted.
  Client mode encrypts on the client; TLS still protects transport identity and access control.

## 8. Compatibility

- Vault identity, configuration layout (for valid configurations), payload/sidecar names, age
  binary format and metadata field meanings are unchanged from Age Inbox 0.1.0.
- A configuration without `mode` remains a server-mode vault. Changing mode does not re-encrypt or
  migrate existing payloads.
- No re-encryption or key migration is required by the refactor. Existing valid vaults are read
  in place. Legacy sidecars without `filesize` are valid.
- Configuration files missing permissions need an explicit operator edit as described in §4.1.
- The HTTP surface keeps the original `/inbox...` routes and adds `/v2/...`; clients migrating
  from legacy ambiguous sizes (`size`, `filesize`, ciphertext/plaintext) and wildcard paths
  should use v2 as documented in OpenAPI.
- The Rust library API changed from the old async `age-inbox-core` crate to the synchronous
  `age-inbox` crate.

## 9. Non-goals

- HTTP contract details, transport configuration, auth schemes and client session isolation.
- Multi-process coordination over one shared vault directory.
- Key rotation, password change, re-encryption or post-quantum recipients.
- Cryptographic sender authentication, payload-to-sidecar binding, verifying that a
  client-mode deposit decrypts under a specific recipient on the server, or random-access
  authenticity of chunks that a ranged read never visits.
- Recovery from a crash between sidecar and payload publication; incomplete deposits are simply
  not listed.
