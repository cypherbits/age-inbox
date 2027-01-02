# HTTP API Reference

The normative contract is [`openapi.yaml`](openapi.yaml), validated against OpenAPI 3.1.1 in CI.
This page is an orientation index; field-level schemas, headers, status codes and examples belong
to the OpenAPI document. Behavioral details and flows are in [`PROTOCOL.md`](PROTOCOL.md).

## Versions

`info.version` is the HTTP contract version (`2.1.0` and later), independent from Cargo package
versions.

- **v2 (`/v2/inbox...`)** — recommended for new clients: structured errors, query `path` parameter
  for nested paths, explicit `plaintext_size` / `ciphertext_size`, custom metadata nested under
  `extended`, and JSON 416 with `Content-Range`.
- **v1 (`/inbox...`)** — legacy compatibility routes, original response shapes and wildcard paths.

Both versions operate on the same vaults and process-wide unlock state. There is no per-client
session token: after unlock any client that can reach the server can use the open window for that
vault, constrained by permission flags. Unlock lasts one hour by default, can be refreshed, is
closed for everyone by `lock`, and is lost on server restart.

## v2 endpoint summary

| Method | Path (relative to server) | Permission | Unlock |
|---|---|---|---|
| POST | `/v2/inbox` | — | No |
| GET | `/v2/inbox/{name}/config` | — | No |
| POST | `/v2/inbox/{name}/upload[?path=sub/dir]` | `allow_upload`; subfolders also `allow_subfolders` | No |
| POST | `/v2/inbox/{name}/unlock` | `allow_lock_unlock` | No |
| POST | `/v2/inbox/{name}/lock` | `allow_lock_unlock` | No |
| GET | `/v2/inbox/{name}/list` | `allow_list`; names also gated by `allow_metadata` | Yes |
| GET | `/v2/inbox/{name}/metadata?path=...` | `allow_metadata` | Yes |
| GET | `/v2/inbox/{name}/download?path=...` | `allow_download` | Yes |
| DELETE | `/v2/inbox/{name}/delete?path=...` | `allow_delete` | Yes |
| GET | `/v2/inbox/{name}/raw/list` | `allow_list` | No |
| GET | `/v2/inbox/{name}/raw/download?path=...` | `allow_download` | No |
| GET | `/v2/inbox/{name}/raw/metadata?path=...` | `allow_download` and `allow_metadata` | No |
| DELETE | `/v2/inbox/{name}/raw/delete?path=...` | `allow_delete` | No |

Uploads accept one multipart `file` part plus optional `filename`, `origin`, `extended` JSON and
unknown string fields. Non-file fields are limited to 64 KiB, serialized metadata to 256 KiB,
request bodies to `MAX_UPLOAD_SIZE_BYTES` (1 GiB default). Responses use:

```json
{"error":{"code":"vault_locked","message":"Vault is locked"}}
```

On success, download bodies are `application/octet-stream`; v2 range requests follow RFC 9110
single-range semantics documented in the OpenAPI description and `PROTOCOL.md`. The decrypted
Range total comes from the authenticated age payload, not sidecar `filesize`; plaintext length
lookup authenticates the final chunk and only intersecting chunks are decrypted. On `416` v2 sends
the JSON error envelope and `Content-Range: bytes */N`.

Decrypted `list`, `metadata` and `download` responses in both API versions include
`Cache-Control: no-store`, including errors. Raw endpoints stream ciphertext without that header.
`/v2/inbox/{name}/raw/metadata?path=...` accepts a payload path and returns the adjacent encrypted
`.meta.age` sidecar unchanged, with the same range behavior over sidecar ciphertext.

## v1 differences

- `POST /inbox` returns the same creation shape; config/list/metadata/download/delete use wildcard
  paths under `/inbox/{name}/...`.
- List entries use `size` (ciphertext) instead of `ciphertext_size`; `/metadata` overwrites
  `filesize` with ciphertext bytes instead of separate size fields.
- Handler errors remain `{"error":"message"}`; Axum rejections and `416` remain plain text.
- Owner delete returns `403` when locked/expired instead of v2 `401` codes.
- `download` requires a decryptable sidecar and uses its filename regardless of `allow_metadata`
  (v2 hides original name/origin from list/download when `allow_metadata` is false).
- v1 routes remain part of `openapi.yaml` and are covered by regression tests.

## Configuration

- `--host`, `--port`, `--vaults-dir`, `--https` CLI flags. `--https` reuses or generates
  `cert.pem`/`key.pem` in the working directory.
- `CORS_ALLOWED_ORIGINS` enables CORS when set (`*` or CSV); other `CORS_*` variables refine
  methods/headers/exposed headers/credentials/max-age. `CORS_ALLOWED_HEADERS` always includes
  `content-type` and `range` when a list is configured; exposed headers always include
  `content-disposition`, `content-range`, `accept-ranges`. Wildcard `*` values cannot be combined
  with `CORS_ALLOW_CREDENTIALS=true`; invalid combinations fail startup cleanly (`try_router`
  returns an error), without a `tower-http` panic.
- `MAX_UPLOAD_SIZE_BYTES` sets the router body limit; `RUST_LOG` configures tracing.
- Vault directory is set only by `--vaults-dir` (the container command passes `/app/vaults`).
