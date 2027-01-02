# Protocol and HTTP Behavior

> Normative machine contract: [`openapi.yaml`](openapi.yaml). Identifier/storage rules:
> [`SPECIFICATION.md`](SPECIFICATION.md). Endpoint index: [`API.md`](API.md).

The server exposes plain HTTP/1.1 or HTTP/2 over optional TLS, JSON control messages and streamed
binary bodies. The project-specific behavior layered on HTTP is described here. Examples use
`http://localhost:3000`.

## 1. Actors and trust

| Actor | Needs | Can do |
|---|---|---|
| Server-mode uploader | Network access, `allow_upload` (and `allow_subfolders` for subfolders) | Upload plaintext; server encrypts. No key material required. |
| Client-mode uploader | Network access, `allow_upload`, vault X25519 public key | Encrypt payload and metadata locally; upload ciphertext unchanged. |
| Password holder | Vault password (server-mode vault only) | Trigger the **process-wide** unlock, then use allowed unlocked operations. |
| Any network client | Network access and permission flags | Raw list/download; raw delete when `allow_delete` is true. Raw endpoints work in both modes. |

In **server mode**, server-side encryption means the host processes plaintext before writing
ciphertext; it is not end-to-end encryption and the public recipient is not an upload credential.
In **client mode**, the server receives only pre-encrypted age files and never holds the private key
or plaintext. Use TLS on untrusted networks and secure the host/filesystem in both modes.

## 2. Versions and paths

- `/inbox...` is the legacy v1 API, preserved for existing clients.
- `/v2/inbox...` is the contract for new clients. Nested paths use the `path` **query parameter**
  so paths are representable in OpenAPI; v1 keeps wildcard path capture.
- Both versions share storages, configs, permissions and the process-wide unlock map.

| Operation | Permission | Unlock | v2 route | v1 route | Mode |
|---|---|---|---|---|---|
| Create vault | — | No | `POST /v2/inbox` (`server` with password or `client` with `public_key`) | `POST /inbox` (server only) | both |
| Read config | — | No | `GET /v2/inbox/{name}/config` | `GET /inbox/{name}/config` | both |
| Upload root/subfolder (plaintext) | `allow_upload` (+ `allow_subfolders`) | No | `POST /v2/inbox/{name}/upload[?path=]` | `POST /inbox/{name}/upload[/{path}]` | Server only |
| Upload encrypted payload + sidecar | `allow_upload` (+ `allow_subfolders`) | No | `POST /v2/inbox/{name}/upload-encrypted[?path=]` | — (v2 only) | Client only |
| Unlock / lock | `allow_lock_unlock` | No | `POST /v2/inbox/{name}/unlock`, `/lock` | same under `/inbox` | Server only |
| List with metadata | `allow_list` (+ metadata flag for names) | **Yes** | `GET /v2/inbox/{name}/list` | `/inbox/{name}/list` | Server only |
| Metadata | `allow_metadata` | **Yes** | `GET /v2/inbox/{name}/metadata?path=` | `/inbox/{name}/metadata/{path}` | Server only |
| Download decrypted | `allow_download` | **Yes** | `GET /v2/inbox/{name}/download?path=` | `/inbox/{name}/download/{path}` | Server only |
| Delete payload | `allow_delete` | **Yes** | `DELETE /v2/inbox/{name}/delete?path=` | `/inbox/{name}/delete/{path}` | Server only |
| Raw list | `allow_list` | No | `GET /v2/inbox/{name}/raw/list` | `/inbox/{name}/raw/list` | both |
| Raw download | `allow_download` | No | `GET /v2/inbox/{name}/raw/download?path=` | `/inbox/{name}/raw/download/{path}` | both |
| Raw metadata download | `allow_download` and `allow_metadata` | No | `GET /v2/inbox/{name}/raw/metadata?path=` | — (v2 only) | both |
| Raw delete | `allow_delete` | No | `DELETE /v2/inbox/{name}/raw/delete?path=` | `/inbox/{name}/raw/delete/{path}` | both |

Vault names are single portable components; relative paths use `/` and reject empty/`.`/`..`/hidden
segments and backslashes, resolving inside the canonical vault root without symlink escapes. Legacy
non-portable entries are skipped by listings rather than failing them. Only `.age` payloads (not
`.meta.age`) are valid file targets.

The mode is read from `mode: server|client` in `.inbox-age.config` on every request. Configs
without a `mode` line are server mode; duplicate or unknown values fail closed. `mode: client`
rejects plaintext upload, unlock/lock, decrypted list/metadata/download, owner delete and v1/v2
paths for those operations with `403 vault_mode_not_allowed` (v1 uses its error envelope).
`mode: server` rejects `upload-encrypted`. Raw list/download/metadata/delete remain available in
both modes according to permissions.

## 3. Global unlock semantics (v1 and v2, server mode only)

- Client-mode vaults have no server identity and reject unlock and lock.
- Unlock derives the identity from `(password, vault name)` and compares the public recipient.
  It runs Argon2 on a blocking worker with bounded concurrency.
- **There is no session token.** The server stores one identity per vault name in process memory.
  All clients share it. Cross-client use is intentional, not an isolation bug to work around.
- Default window: one hour; repeated unlock refreshes expiry. Lock removes the entry for all
  clients immediately. Restart clears all entries.
- Lock/unlock operations for a vault are serialized with the same per-vault lock, so a lock
  queued behind an in-flight unlock ends locked. Global map locks are held only for map access.
- Every unlocked endpoint uses the same expiry-aware lookup, including delete. Expired entries are
  evicted on lookup and periodically by a background reaper (`spawn_expiry_reaper`).
- Permissions are read from `.inbox-age.config` on every request. Missing/invalid permissions
  fail with 500, never permissive defaults.

Legacy status differences: owner delete on v1 returns `403` for locked/expired (old contract);
v2 returns `401` with `vault_locked` or `vault_unlock_expired`.

## 4. Upload flow

1. Validate name/query path and load config; require `allow_upload` and, when a subfolder is
   supplied, `allow_subfolders` and valid subpath.
2. Require one multipart `file` part. Non-file fields max 64 KiB each, at most 1024 non-file
   fields and 512 KiB of cumulative metadata input (field names and values), serialized metadata
   max 256 KiB, body max `MAX_UPLOAD_SIZE_BYTES` (default 1 GiB). Violations return 413 and abort
   staging.
3. Stream file chunks through a bounded channel into blocking `UploadStaging::write_payload`;
   chunks are encrypted incrementally as age ciphertext in a temporary file and synced.
4. Reserved fields: `filename` (non-empty wins; else multipart part filename), `origin`, and
   `extended` JSON object. Unknown named fields become extended string entries. Duplicate reserved
   fields, duplicate unknown fields, collisions between `extended` JSON and named fields, reserved
   keys (`filename`, `origin`, `filesize`) and invalid JSON/UTF-8 are rejected with 400.
5. Validate metadata, encrypt/sync sidecar temporary file, publish sidecar, then publish payload
   without overwriting pre-existing files. Any failure removes this upload's temporary/partially
   published files. `metadata.filesize` is taken from the bytes counted by the encrypting writer
   and is also returned as `plaintext_size`.
6. v2 response: `200 {"path": "sub/drop-<hex>.age", "plaintext_size": N}`. v1 response:
   `200 {"message": "File <path> uploaded successfully"}`.

This flow is available only for `mode: server` vaults. `POST /v2/inbox` creates server mode when
`mode` is omitted or `"server"` and requires `password`; it rejects `public_key`. For `mode:
"client"` creation requires a valid classic age X25519 `public_key` and rejects `password`.
Passing the wrong field combination returns `400 invalid_request`; an invalid recipient returns
`400 invalid_public_key`.

### 4.1 Client-encrypted upload (v2, client mode)

`POST /v2/inbox/{name}/upload-encrypted[?path=...]` requires `allow_upload` (and
`allow_subfolders` for paths) and no unlock. The multipart body must contain exactly one binary
`file` part (raw `.age`) and one binary `metadata` part (raw `.meta.age`); duplicate, missing or
unknown parts are rejected. The payload is bounded by `MAX_UPLOAD_SIZE_BYTES`; metadata ciphertext
is limited to 320 KiB (`MAX_METADATA_BYTES` plus overhead). Both files must have a valid binary
age v1 header with an X25519 recipient stanza and must not be scrypt-encrypted; validation reads
at most the first 64 KiB of each file (header and nonce prefix) and never limits accepted payload
size by that inspection budget. Validation failure returns `400 invalid_encrypted_file`. The server cannot prove the file is decryptable by the
configured recipient because X25519 recipient stanzas are anonymous. It stores both parts
unchanged under generated `drop-...` names using the same temporary-file, sync and sidecar-first
no-clobber publication as server uploads. Response:
`200 {"path": "sub/drop-<hex>.age", "ciphertext_size": N}` where `N` is the payload ciphertext
size. The owner retrieves the pair through raw endpoints and decrypts locally.

## 5. Download and HTTP Range

Both decrypted and raw downloads implement single-range RFC 9110 semantics:

| Situation | Result |
|---|---|
| No `Range`, unknown unit, multiple ranges, malformed syntax, or any `If-Range` | `200` full representation |
| Single valid satisfiable `bytes=a-b`, `a-`, `-n` | `206`, exact `Content-Length`, `Content-Range`, `Accept-Ranges: bytes` |
| Suffix `-n` larger than a non-empty representation | `206` whole representation `0-(size-1)/size` |
| Valid range but unsatisfiable (`start >= size`, inverted bounds, `-0`) | `416`, `Content-Range: bytes */size` |
| Zero-length **plaintext** with any Range | `200` empty (Range ignored) |

`If-Range` is intentionally ignored with full 200 because no matching strong validator is emitted.
The request headers are parsed and filtered before a decrypted download asks age for its
authenticated plaintext size; ignored or malformed ranges therefore do not read the final chunk.
A usable `bytes=` range still authenticates the final chunk to resolve bounds or report `416`.
`Content-Disposition` follows RFC 6266: safe quoted ASCII fallback; UTF-8 `filename*` when needed;
controls/quotes/backslashes cannot break the header.

### 5.1 Decrypted download (server mode only)

1. Client-mode vaults reject decrypted download with `403 vault_mode_not_allowed`.
2. Load config, require `allow_download`, require active unlock, require payload and an existing
   sidecar. Missing sidecar is v1 500 and v2 404 `metadata_not_found`.
2. If metadata is allowed, decrypt sidecar for the filename/origin. If `allow_metadata` is false,
   v2 does not decrypt the sidecar and uses the stored drop filename; v1 preserves legacy behavior.
3. Open `DecryptedFile<File>` once. If a `bytes=` range needs resolution, call
   `plaintext_len()`: it seeks to the age ciphertext end, authenticates the **final age chunk** and
   obtains the plaintext total. Sidecar `filesize` is never used for sizing.
4. Resolve range. For `206`, seek over ciphertext to the requested plaintext offset and stream
   exactly `end - start + 1` bytes through a bounded channel from a blocking worker. For full
   `200`, stream sequential decryption. Errors before headers return an error response; errors
   after headers end the response body with an error.
5. A range authenticates the final chunk and the chunks it reads, not omitted chunks.

This replaces the old fallback that buffered a full range/whole file in memory; a finite Range on
a large file now uses bounded buffers. Raw download seeks the ciphertext file directly and uses the
same range decision/header rules. Uploads, decrypted downloads and raw payload/metadata downloads
share the process-wide `MAX_CONCURRENT_STREAMS` limit (default 64); a raw response keeps its slot
until the body finishes, fails or the client disconnects.

All decrypted `/list`, `/metadata` and `/download` responses in both API versions carry
`Cache-Control: no-store`, including error responses. Raw endpoints do not add that header.

### 5.2 Raw metadata download (v2)

`GET /v2/inbox/{name}/raw/metadata?path=...` accepts a payload path (`.age`, not `.meta.age`) and
streams the adjacent encrypted `.meta.age` sidecar unchanged. It requires both `allow_download`
and `allow_metadata`, needs no unlock, uses the same RFC 9110 single-range decisions as raw
payload download, and measures ranges over sidecar ciphertext bytes. A missing payload returns
`404 file_not_found`; a missing sidecar returns `404 metadata_not_found`; direct `.meta.age`
paths are rejected with `400 invalid_path`.

## 6. Errors

Legacy v1 handler errors: `{"error":"message"}`; extractor rejections and 416 may be plain text.

V2 always uses:

```json
{"error":{"code":"vault_locked","message":"Vault is locked"}}
```

Stable v2 codes include `invalid_name`, `invalid_path`, `invalid_query`, `missing_path`,
`invalid_multipart`, `missing_file`, `missing_filename`, `invalid_metadata`, `payload_too_large`,
`unsupported_media_type`, `invalid_json`, `invalid_request`, `vault_exists`, `vault_not_found`,
`vault_config_missing`, `invalid_vault_config`, `vault_permissions_missing`, `invalid_password`,
`vault_locked`, `vault_unlock_expired`, `permission_denied`, `subfolders_not_allowed`,
`vault_mode_not_allowed`, `invalid_public_key`, `invalid_encrypted_file`, `missing_metadata`,
`metadata_not_found`, `file_not_found`, `range_not_satisfiable`, `route_not_found`,
`method_not_allowed`, `crypto_error`, `storage_error`, `metadata_error`, `internal_error`.

V2 `416` uses the JSON envelope with `Content-Range: bytes */N`. V1 `416` remains plain text
`Range not satisfiable` with the same header. Unknown v2 routes/methods return structured JSON
404/405; v1 keeps Axum defaults.

## 7. Size semantics

| Location | Field | Meaning |
|---|---|---|
| Encrypted sidecar JSON | `filesize` | Optional plaintext bytes counted during upload |
| v1 `/list` and `/metadata.filesize` | `size` / `filesize` | Ciphertext bytes on disk (legacy) |
| v1 raw list | `size` | Ciphertext bytes on disk |
| v2 list | `ciphertext_size` | Ciphertext bytes on disk |
| v2 metadata | `plaintext_size` | Optional sidecar plaintext bytes |
| v2 metadata | `ciphertext_size` | Ciphertext bytes on disk; custom fields are nested under `extended` |
| v2 upload response (server mode) | `plaintext_size` | Plaintext bytes streamed |
| v2 upload-encrypted response (client mode) | `ciphertext_size` | Payload ciphertext bytes stored |
| `Content-Range` on decrypted Range | total | Authenticated plaintext bytes from payload |
| `Content-Range` on raw Range | total | Ciphertext bytes on disk |

The payload is the source of truth for decrypted Range sizing even if the sidecar is missing
`filesize` or contains a stale/wrong value. Sidecars without `filesize` are valid.

## 8. Compatibility and migration

Existing valid vaults continue to work without re-encryption: same identity derivation, config,
file names, binary age payloads and sidecar JSON. A config without `mode` is treated as `server`.
Changing an existing vault to client mode does not re-encrypt files and disables server-side
decryption for all its contents. Historical configs without complete `permissions`
fail closed with `Vault permissions are missing; update .inbox-age.config with explicit
permissions`; add the permission JSON line manually—keys and ciphertext do not change. Incomplete
payloads without sidecars are skipped by listing. New clients should use `/v2` query paths,
explicit size names and structured errors; v1 remains available for old clients.
