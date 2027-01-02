# Architecture

> Related: [`SPECIFICATION.md`](SPECIFICATION.md) · [`PROTOCOL.md`](PROTOCOL.md) ·
> [`API.md`](API.md) · [`openapi.yaml`](openapi.yaml) ·
> [`crates/age-inbox/API.md`](../crates/age-inbox/API.md)

## Workspace

```
.
├── Cargo.toml                         # workspace; shared dependency versions and release profile
├── crates/
│   ├── age-inbox/                     # package age-inbox (lib age_inbox)
│   │   ├── src/crypto.rs              # explicit Argon2id + X25519 derivation
│   │   ├── src/content.rs             # streaming age encrypt/decrypt + seekable ranges
│   │   ├── src/config.rs              # strict vault configuration, mode and permissions
│   │   ├── src/metadata.rs            # encrypted JSON metadata, size limits
│   │   ├── src/paths.rs               # portable names, vault resolution, symlink checks
│   │   ├── src/storage.rs             # listing, sidecar resolution, safe deletion
│   │   ├── src/vault.rs               # exclusive create (server/client modes), unlock, staging upload/publication
│   │   ├── tests/                     # unit/integration tests + legacy fixtures
│   │   └── API.md
│   └── age-inbox-server/              # package age-inbox-server (lib age_inbox_server + binary)
│       ├── src/api/                   # handlers, state, errors, multipart, range/header helpers
│       ├── src/main.rs                # CLI, runtime, TLS, background expiry reaper
│       └── tests/                     # legacy v1, v2, concurrency, OpenAPI and binary e2e tests
├── docs/                              # specification and HTTP contract
└── scripts/validate_openapi.py        # structural + path parity validation used in CI
```

The library is synchronous (`std::io`) and has no HTTP, Tokio, `axum`, or `clap` dependency.
The server depends on the library and adapts it to Axum/Tokio.

## Library boundaries

| Module | Responsibility |
|---|---|
| `crypto` | `derive_keys`, `vault_name_salt`; explicit parameters and compatibility. |
| `content` | Streaming `encrypt_reader_to_writer` / `decrypt_age_file_to_writer`, `DecryptedFile<R: Read + Seek>` and `MAX_METADATA_BYTES`. |
| `config` | `VaultMode` (`server`/`client`), `VaultPermissions`, `VaultConfig`, strict `parse_vault_config` / `read_vault_config_file`. |
| `metadata` | `FileMetadata`, validation, size-limited encrypted sidecar read/write. |
| `paths` | portable name/subpath validators, sidecar naming, canonical containment, safe subdir creation. |
| `storage` | `list_payloads`, `resolve_payload`, `resolve_sidecar`, `delete_payload`. |
| `vault` | `create_vault` (server), `create_client_vault` (public recipient), `unlock_vault` (stateless, server mode), `UploadStaging`, `EncryptedUploadStaging`, publication helpers, filename generation. |
| `error` | `InboxError` variants for configuration, validation, I/O, crypto, ranges and limits. |

Storage/JSON modules are behind the default `storage-json` feature. With `default-features = false`
only identity derivation and content streaming are compiled.

### Library guarantees

- **Exclusive vault creation:** `create_vault` derives the key first and uses `create_dir`
  (not a check-then-create) so concurrent creators have one winner; config is written via an
  exclusive temporary file and rename. Failure before publish removes the empty vault directory.
  `create_client_vault` validates the supplied X25519 recipient and stores it without deriving or
  persisting any private key.
- **Vault verification:** `unlock_vault` resolves a real non-symlink vault directory, strictly
  parses config, rejects client-mode vaults, derives the identity and compares the public
  recipient. It stores no session.
- **Staged uploads:** `UploadStaging::create` reserves two unique `.tmp` files. `write_payload`
  finalizes and syncs encrypted payload; `finish(metadata)` validates/encrypts/syncs metadata, then
  publishes sidecar first and payload second using `hard_link` + removal so existing destinations
  are never overwritten. Failure removes the operation's published sidecar; `Drop` removes
  temporary files. `EncryptedUploadStaging` follows the same lifecycle for client-encrypted files,
  validates both age v1 X25519 headers before publication and stores bytes unchanged.
- **Canonical paths:** existing targets and sidecars are canonicalized and checked against the
  canonical vault root; symlinks are rejected.
- **Strict config:** absent permissions return `MissingPermissions`; malformed or partial
  permissions return `InvalidConfig`. Nothing is defaulted or rewritten on read.
- **Limits and ranges:** metadata read/write enforces 256 KiB. Encrypted client uploads inspect at
  most the first 64 KiB of each file for age header validation. Range start/end and plaintext bounds
  are checked; a premature EOF is an error. Full decryption authenticates all chunks.

## Server boundaries

### Shared state

```rust
pub struct AppState {
    pub unlocked_vaults: Arc<RwLock<HashMap<String, UnlockedVault>>>,
    pub vaults_dir: PathBuf,
    // per-vault striped async mutexes, KDF/stream semaphores, unlock duration
}
```

`AppState::new` creates defaults: 64 stripes, KDF concurrency 2, shared stream concurrency 64,
one-hour unlock window. `AppState::with_stream_concurrency` sets the stream limit explicitly;
the binary reads `MAX_CONCURRENT_STREAMS` once at startup and rejects zero, non-numeric or
out-of-range values. `AppState::with_unlock_duration` exists for tests. Only `unlocked_vaults` is mutable
domain state; identities are keyed by vault name and shared process-wide. Only server-mode vaults
use this state; client-mode vaults have no server identity.

### Mode policy

Mode and permissions are read from `.inbox-age.config` on every request. Client-mode vaults reject
plaintext uploads, unlock/lock, decrypted list/metadata/download and owner delete in v1 and v2
(`403 vault_mode_not_allowed` in v2; legacy error envelope in v1). Server-mode vaults reject
`upload-encrypted`. Raw endpoints work in both modes under their permission flags.

Normal and raw listings share one entry collector; each endpoint applies its own permissions and
unlock checks, and only the normal listing may decrypt sidecars for metadata. The collector opens
and canonicalizes the vault root once and reuses the payload size obtained while validating each
resolved file, avoiding repeated root and size queries per entry.

### Session operations and ordering

- Argon2 derivation runs on `spawn_blocking`, never inside the global map lock, with an async
  semaphore limiting concurrent KDF work.
- `unlock` and `lock` both take the per-vault stripe lock. Unlock verifies off-lock, inserts into
  the map while holding the stripe, then releases. Lock waits on the stripe and removes the entry.
  Therefore a lock queued after an in-flight unlock leaves the vault locked.
- Every unlocked operation (`list`, `metadata`, `download`, `delete`) uses
  `AppState::unlocked_identity`, which evicts expired entries and distinguishes locked from
  expired. `spawn_expiry_reaper` removes expired entries even without incoming requests.
- `lock` returns `vault_not_unlocked` when no entry exists. Permission `allow_lock_unlock` is read
  from config inside the operation before changing state.

### Request lifecycle

1. Validate vault name/path early; load config off the runtime in `spawn_blocking` (every request
   re-reads config, so mode and policy changes apply immediately and invalid config fails closed).
2. Apply the vault mode and permission flags. Unlocked endpoints fetch the identity through the
   shared state only for server-mode vaults.
3. Run filesystem/crypto work in blocking tasks. Uploads and decrypted downloads bridge blocking
   code and async bodies through bounded `tokio::sync::mpsc` channels (capacity 8 for upload, 4
   for downloads). Upload parser errors drop the sender, causing the staging task to see an
   incomplete stream, clean temporary files, and complete before the error response is sent.
   `upload-encrypted` streams the raw payload part and buffers only the bounded metadata part before
   publishing.
4. Map domain errors centrally to HTTP errors. V2 renders `{"error":{"code","message"}}`; v1
   preserves the old `{"error":"message"}` envelope and plain-text 416 responses.

### Streaming and range behavior

- **Full decrypted download:** decryptor and filename are opened before response headers; a
  blocking worker streams `DecryptedFile::copy_all` into the bounded channel. Errors after headers
  terminate the body.
- **Ranged decrypted download:** the same `DecryptedFile` (opened once) authenticates the final
  chunk to get plaintext length before resolving the range. `read_exact_range` seeks over ciphertext
  and decrypts only intersecting chunks; `206` carries exact Content-Length/Content-Range. If the
  client disconnects, the channel send fails, the blocking task stops and its stream permit is
  released.
- **Raw payload and metadata download:** seeks the ciphertext file on disk, streams through a
  16 KiB buffer and uses the same RFC 9110 range decision. Raw responses hold the shared stream
  permit until the body completes, fails or is dropped; uploads and decrypted downloads share the
  same limit. The v2 metadata variant resolves the payload's adjacent `.meta.age` sidecar. Decrypted downloads parse and filter `Range` before calling `plaintext_len`, so ignored
  headers do not read the final chunk. Decrypted read routes add `Cache-Control: no-store` through
  a route-scoped middleware.
- **Range decisions** (shared): single `bytes=` range; suffix larger than a non-empty file selects
  the whole representation; valid-but-unsatisfiable returns 416 with `Content-Range: bytes */N`;
  zero-length plaintext ignores ranges and returns 200 empty; unknown units, multiple ranges,
  malformed syntax and any `If-Range` are ignored with a full 200.
- **Headers:** `Content-Disposition` is RFC 6266 safe: ASCII fallback with quotes/backslashes and
  controls replaced, plus `filename*=UTF-8''...` when the original differs or is non-ASCII.

### Upload parsing

- Server-mode plaintext uploads require `Content-Type: multipart/form-data`.
- Exactly one `file` part; repeated file parts, repeated reserved fields, empty field names,
  duplicate field keys, collisions with `extended` JSON, reserved extended keys, invalid UTF-8 or
  invalid `extended` JSON are rejected.
- Client-mode `upload-encrypted` requires exactly one `file` and one `metadata` binary part and
  rejects unknown or duplicate parts. Metadata ciphertext is capped at 320 KiB; each file must be
  a valid age v1 file with an X25519 recipient stanza and no scrypt. Header validation reads at
  most the first 64 KiB of each file, independent of payload size.
- `filename` (if non-empty) wins over the multipart part filename; whitespace-only falls back.
- Non-file fields are capped at 64 KiB each, 1024 fields and 512 KiB of cumulative metadata input;
  serialized metadata at 256 KiB; the request body by `DefaultBodyLimit`
  (`MAX_UPLOAD_SIZE_BYTES`, 1 GiB default). All overflow paths return 413 and await staging
  cleanup. Stored `filesize` comes from the encrypting writer's byte count.
- `router_with_max_body_size(state, limit)` exposes an explicit limit for embedders and tests.

### Modules (`crates/age-inbox-server/src/api`)

| Module | Role |
|---|---|
| `mod.rs` | CORS env validation and layer, v1 + v2 routers, JSON fallbacks for v2, body limit; `try_router*` returns configuration errors. |
| `state.rs` | `AppState`, unlock map, stripe/semaphore helpers, expiry reaper. |
| `error.rs` | `ApiError`, `V1Error`, `InboxError` mapping, response envelopes. |
| `types.rs` | Request/response DTOs for both versions. |
| `vault.rs` | create/config/unlock/lock services, mode checks and handlers. |
| `upload.rs` | plaintext and client-encrypted multipart parsing, channel readers, staging orchestration. |
| `list.rs` | unlocked and raw listing, session error helper. |
| `metadata.rs` | decrypted metadata v1/v2 DTO mapping. |
| `download.rs` | decrypted full/range streaming and metadata hiding. |
| `download_raw.rs` | ciphertext payload and metadata sidecar full/range streaming. |
| `delete.rs` | owner (unlock-aware) and raw deletion. |
| `http_range.rs` | RFC 9110 single-range decision parser. |
| `response.rs` | RFC 6266 Content-Disposition, basename/content-type helpers. |
| `util.rs` | blocking helper, vault loading, query path helper. |

## Disk model and failure recovery

See [`SPECIFICATION.md` §4](SPECIFICATION.md#4-on-disk-model). Upload publication is sidecar-first
then payload; a crash between steps can leave a sidecar-only orphan, which is not listed. Failed
in-process uploads roll back the sidecar they created and remove temporary files. The system does
not coordinate multiple server processes sharing one vault directory.

## Testing layers

- **Library:** historical key vectors, a real legacy fixture (70 KB multi-chunk payload, metadata
  with and without `filesize`), config compatibility/fail-closed cases, exclusive concurrent
  creation, staging rollback/no-clobber, portable path/symlink rules, range edge cases and
  instrumented I/O proving a 4 KiB range near the end of a 2 MiB ciphertext touches < 200 KiB.
- **HTTP v1:** the original integration suite remains as regression coverage.
- **HTTP v2:** complete owner flow, global unlock across clients, structured errors, multipart
  validation/limits/cleanup, JSON 413, range matrix, legacy fixture serving, metadata hiding,
  expiry/background eviction, delete restrictions, concurrent uploads, aborted-download permit
  release, lock/unlock race ordering, and client-mode creation, encrypted upload validation,
  local decryption and mode restrictions across v1/v2.
- **Binary e2e:** spawns the compiled server, exercises v2 upload/range/metadata, restarts on the
  same vault directory and verifies persistence, then verifies a legacy fixture is served and
  deleted safely.
- **Contract:** `openapi_contract_tests.rs` parses `docs/openapi.yaml`, resolves refs, checks
  operation IDs/path parameters and route parity; `scripts/validate_openapi.py` validates against
  the OpenAPI 3.1.1 meta-schema in CI.
