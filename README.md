# Age Inbox Service

A secure RESTful **drop-off inbox** written in Rust. Vaults run in one of two modes:

- **`server`**: create a password-protected vault and let clients upload files; the server encrypts
  every upload with the vault's classic X25519 age recipient before it reaches disk, and content can
  be decrypted only after the password re-derives the identity on the server.
- **`client`**: register an age X25519 public key and accept only already-encrypted payloads and
  metadata sidecars. The server stores them unchanged and never unlocks or decrypts them.

Files and uploads are streamed with bounded memory.

## Mental model

- **Server mode write side:** an uploader needs only network access and `allow_upload` (plus
  `allow_subfolders` for nested paths). The server resolves the recipient from
  `.inbox-age.config` and encrypts the payload and metadata sidecar before storing them.
- **Server mode read side:** the owner supplies the password to unlock the vault; a derived age
  X25519 identity is held in server memory for a bounded window. No private key is stored:
  identity is deterministically derived from `(password, vault name)` with Argon2id.
- **Client mode:** the owner generates a standard age X25519 key pair locally and registers only
  the public key (`public_key`) when creating the vault. Clients encrypt the payload and metadata
  before uploading them to `/v2/inbox/{name}/upload-encrypted`; the server stores the `.age` and
  `.meta.age` files unchanged. The owner downloads them via the raw endpoints and decrypts
  locally. The server validates only age v1 structure and X25519 recipient type, not that a file
  decrypts under that specific key.
- **Unlock is process-wide per vault:** only server-mode vaults unlock. No per-client token
  exists. While unlocked, any client that can reach the server can use the allowed operations on
  that vault. Lock closes it for everyone; restart clears it. See
  [docs/PROTOCOL.md](docs/PROTOCOL.md).

> In **server mode**, encryption happens server-side, so the uploader sends plaintext over HTTP and
> must not read what it wrote. This is **not** end-to-end encryption: use TLS on untrusted networks
> and secure the host. In **client mode**, the server never receives the private key or plaintext;
> the public key is not an upload credential. Use TLS to protect metadata and access control.

## Documents

- [docs/SPECIFICATION.md](docs/SPECIFICATION.md) — normative identity, storage, compatibility and security model.
- [docs/CRYPTO_MODEL.md](docs/CRYPTO_MODEL.md) — derivation parameters, streaming and partial-read authentication.
- [docs/PROTOCOL.md](docs/PROTOCOL.md) — HTTP behavior, global unlock, upload, Range and size semantics.
- [docs/API.md](docs/API.md) — endpoint summary and v1/v2 differences.
- [docs/openapi.yaml](docs/openapi.yaml) — machine-readable **OpenAPI 3.1.1** contract (`info.version` 2.3.0).
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — workspace layout, state, request lifecycle and tests.
- [crates/age-inbox/API.md](crates/age-inbox/API.md) — reusable synchronous Rust library API.

## Workspace

| Crate | Artifact | Responsibility |
|---|---|---|
| `crates/age-inbox` | library `age_inbox` | Explicit Argon2id derivation, strict config, metadata, staging publication, streaming age encryption/decryption, seekable plaintext ranges. No HTTP or Tokio dependency. |
| `crates/age-inbox-server` | library `age_inbox_server` + binary `age-inbox-server` | Axum routes v1 and v2, process-wide unlock, permissions, multipart, CORS, TLS, stream workers and body limits. |

Vaults created by earlier versions are read in place; no re-encryption is required. Valid sidecars
without `filesize` remain valid. Historical configs without complete permissions fail closed
and require adding explicit permissions to `.inbox-age.config` (keys and payloads are unchanged);
configs without `mode` keep working as `server` mode.

## Quickstart

### Docker Compose

```bash
docker compose up --build -d
```

Publishes the API on port `3000` and persists `/app/vaults` in the `age-inbox-data` volume.

### Prebuilt image

```bash
docker run -p 3000:3000 -v age-inbox-data:/app/vaults ghcr.io/cypherbits/age-inbox:latest
```

The release workflow builds the server and publishes images to GHCR.

### Native execution

```bash
cargo run --release --bin age-inbox-server
```

Listens on HTTP `0.0.0.0:3000`, uses `./vaults` and creates it if missing. Override:

```bash
cargo run --release --bin age-inbox-server -- \
  --host 127.0.0.1 --port 3001 --vaults-dir ./my-vaults
```

### CLI flags

| Flag | Default | Description |
|---|---|---|
| `--host <IP>` | `0.0.0.0` | Interface to bind. |
| `--port <PORT>` | `3000` | TCP port. |
| `--vaults-dir <PATH>` | `./vaults` | Root directory of all vaults. |
| `--https` | off | Serve TLS with `cert.pem`/`key.pem`, generating a self-signed pair on first run if absent. |

The Docker image runs `age-inbox-server --vaults-dir /app/vaults`; the directory is controlled by
the CLI flag, not by an environment variable.

## HTTP API

The OpenAPI document is the contract. Both `/v2/...` and legacy `/inbox/...` routes are served by
the same process over the same vaults.

| Method | v2 path | Unlock | Permission |
|---|---|---|---|
| POST | `/v2/inbox` | No | — (`mode` defaults to `server`) |
| GET | `/v2/inbox/{name}/config` | No | — |
| POST | `/v2/inbox/{name}/upload[?path=sub/dir]` | No | `allow_upload`, `allow_subfolders`; server mode only |
| POST | `/v2/inbox/{name}/upload-encrypted[?path=sub/dir]` | No | `allow_upload`, `allow_subfolders`; client mode only |
| POST | `/v2/inbox/{name}/unlock` / `lock` | No | `allow_lock_unlock`; server mode only |
| GET | `/v2/inbox/{name}/list` | Yes | `allow_list`, metadata also `allow_metadata`; server mode only |
| GET | `/v2/inbox/{name}/metadata?path=...` | Yes | `allow_metadata`; server mode only |
| GET | `/v2/inbox/{name}/download?path=...` | Yes | `allow_download`; server mode only |
| DELETE | `/v2/inbox/{name}/delete?path=...` | Yes | `allow_delete`; server mode only |
| GET | `/v2/inbox/{name}/raw/list` | No | `allow_list` |
| GET | `/v2/inbox/{name}/raw/download?path=...` | No | `allow_download` |
| GET | `/v2/inbox/{name}/raw/metadata?path=...` | No | `allow_download`, `allow_metadata` |
| DELETE | `/v2/inbox/{name}/raw/delete?path=...` | No | `allow_delete` |

V2 errors are `{"error":{"code":"vault_locked","message":"Vault is locked"}}`. Decrypted and raw
downloads support RFC 9110 single byte ranges. Decrypted Range totals are authenticated from the
age payload (not sidecar `filesize`); the final chunk and only intersecting chunks are decrypted,
and the response is streamed with bounded buffers. Decrypted `list`, `metadata` and `download`
responses in both API versions include `Cache-Control: no-store`, including errors. The v2 raw
metadata download returns the adjacent `.meta.age` sidecar bytes for a payload path without
unlocking. Client-mode vaults reject unlock/lock, decrypted reads, owner delete and plaintext
uploads with `403 vault_mode_not_allowed`; raw endpoints remain available according to
permissions. `/upload-encrypted` takes exactly one binary `file` and one binary `metadata` part
(both age v1 X25519 files) and returns `path` plus `ciphertext_size` of the payload. Legacy v1
routes keep `size`/`filesize` as ciphertext bytes and the old error envelope; v2 uses
`ciphertext_size`/`plaintext_size`.

Example:

```bash
VAULT=docs
PASS='choose-a-strong-password'
curl -sS -X POST http://localhost:3000/v2/inbox \
  -H 'content-type: application/json' \
  -d "{\"name\":\"$VAULT\",\"password\":\"$PASS\",\"permissions\":{\"allow_subfolders\":true}}"

curl -sS -X POST "http://localhost:3000/v2/inbox/$VAULT/upload?path=reports" \
  -F filename=report.pdf -F file=@report.pdf

curl -sS -X POST "http://localhost:3000/v2/inbox/$VAULT/unlock" \
  -H 'content-type: application/json' -d "{\"password\":\"$PASS\"}"

curl -sS "http://localhost:3000/v2/inbox/$VAULT/list"

FILE=$(curl -sS "http://localhost:3000/v2/inbox/$VAULT/list" | python -c \
  'import json,sys; print(json.load(sys.stdin)[0]["path"])')
curl -sS "http://localhost:3000/v2/inbox/$VAULT/download?path=$FILE" -H 'Range: bytes=0-1023' -o part.bin
curl -sS -X POST "http://localhost:3000/v2/inbox/$VAULT/lock"
```

### Environment variables

| Variable | Default | Description |
|---|---|---|
| `CORS_ALLOWED_ORIGINS` | unset | CSV origins or `*`; CORS stays disabled when unset. |
| `CORS_ALLOWED_METHODS` | unset | CSV methods or `*`. |
| `CORS_ALLOWED_HEADERS` | unset | CSV headers or `*`; `content-type` and `range` are always added to a configured list. |
| `CORS_EXPOSE_HEADERS` | unset | CSV; `content-disposition`, `content-range` and `accept-ranges` are always added to a configured list. |
| `CORS_ALLOW_CREDENTIALS` | `false` | `true/false`, `1/0`, `yes/no`, `on/off`. |
| `CORS_MAX_AGE_SECS` | unset | Preflight cache seconds. |
| `MAX_UPLOAD_SIZE_BYTES` | `1073741824` (1 GiB) | Router request body limit; overflow returns 413. |
| `MAX_CONCURRENT_STREAMS` | `64` | Shared limit for active uploads and raw or decrypted downloads. Must be a positive integer; invalid values fail startup. |
| `RUST_LOG` | `info` | `tracing` filter. |

Uploads also enforce 64 KiB per non-file multipart field, 1024 non-file fields, 512 KiB of
cumulative metadata input and 256 KiB serialized metadata. Encrypted metadata parts in
`upload-encrypted` are limited to 320 KiB of ciphertext; age header validation inspects at most
the first 64 KiB of each file.

CORS is enabled only when `CORS_ALLOWED_ORIGINS` is set. `CORS_ALLOW_CREDENTIALS=true` cannot be
combined with a wildcard (`*`) origin, methods, headers or exposed headers; the server rejects that
configuration at startup with a clear error instead of panicking. When embedding the router, use
`age_inbox_server::api::try_router` to handle configuration errors as `Result`.

## Vault storage

```
<vaults-dir>/<vault-name>/
├── .inbox-age.config
├── drop-<32 lowercase hex>.age
├── drop-<32 lowercase hex>.meta.age
└── <subfolder>/...
```

`.inbox-age.config` contains `inbox-name` (informational), `mode` (`server` or `client`; missing
means `server`), validated `public-key` and mandatory `permissions` JSON with all seven flags
(`allow_subfolders`, `allow_upload`, `allow_download`, `allow_list`, `allow_delete`,
`allow_metadata`, `allow_lock_unlock`). Permissions and mode are re-read on every request and
missing/malformed values never fall back to permissive defaults. Sidecar `filesize` is optional
plaintext size recorded at upload in server mode. Payload and sidecar are separate age files
associated by filename; they are not cryptographically bound.

## Development and tests

```bash
cargo fmt --all
cargo clippy --workspace --all-features --all-targets -- -D warnings
cargo test --workspace --all-features --locked
python -m pip install openapi-spec-validator
python scripts/validate_openapi.py
```

The suite covers compatibility vectors and a legacy fixture from the previous version, strict
config parsing, concurrent exclusive vault creation, staging rollback/no-clobber, portable paths
and symlink containment, instrumented partial-read I/O bounds, all legacy v1 tests, comprehensive
v2 HTTP tests (multipart, errors, ranges, permissions, expiry, reaper, concurrency, aborted
clients), OpenAPI contract parity and binary end-to-end tests including restart persistence.
