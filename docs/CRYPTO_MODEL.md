# Age Inbox Cryptographic Model

> Normative details: [`SPECIFICATION.md`](SPECIFICATION.md) · HTTP behavior: [`PROTOCOL.md`](PROTOCOL.md)

## Layers

Age Inbox uses the age v1 format through the Rust `age` crate (the library behind `rage`). It does
not define custom cryptography. `age` provides X25519 recipient encryption, STREAM chunk
encryption/authentication and binary file framing. Age Inbox adds deterministic server-mode vault
identities, storage conventions, client-mode deposit validation and inbox semantics.

Classic X25519 is the vault format. The `age` dependency explicitly enables `legacy` (writing and
reading classic recipients) instead of `legacy-decrypt` only. Post-quantum recipients are not part
of this version.

## Modes and identity

- **Server mode** (`mode: server`, the default): the vault identity is derived deterministically
  from `(password, vault_name)` on the server. The server encrypts plaintext uploads and can hold
  the identity in memory during an unlock window.
- **Client mode** (`mode: client`): the owner generates a standard age X25519 identity locally and
  registers only its public recipient. The vault name and any password do not derive this key.
  The server never receives the private key, never unlocks the vault and never decrypts deposits.

## Deterministic server-mode identity

A server-mode vault keypair is derived from `(password, vault_name)`:

1. Salt: 16 bytes = first up to 16 UTF-8 bytes of the vault name, padded at index `i` with
   `i ^ 0xAA` when the name is shorter; longer names use only the first 16 bytes.
2. Argon2id v0x13 with explicit parameters: 19 MiB memory, 2 iterations, 1 lane, 32-byte output,
   no associated data or key id.
3. Encode as uppercase Bech32 `AGE-SECRET-KEY-...` and parse as an `age::x25519::Identity`; derive
   the public recipient with `to_public()`.

The password, raw derived bytes and encoded secret use zeroizing buffers. No password hash,
verifier or private key is written to disk. Verification re-derives the candidate identity and
compares its public recipient with the stored public recipient.

Only the first 16 bytes of the vault name contribute to the salt; that historical construction is
kept for compatibility. Renaming a vault or using a different name changes the identity.

## Storage

- Payloads are binary `.age` files encrypted to the vault recipient.
- `.meta.age` sidecars contain encrypted JSON metadata, encrypted to the same recipient.
- `.inbox-age.config` contains the mode, public recipient and permission flags.
- Payload and sidecar are independent age files associated by filename; the format does not
  cryptographically bind a sidecar to a payload or identify an uploader.

Metadata sidecar `filesize` is recorded as plaintext upload size in server mode. It is optional and
is never trusted for decryption or HTTP Range sizing, which authenticate the payload's final chunk
instead.

## Client-mode validation boundary

Client-mode uploads are stored byte-for-byte unchanged after validating each file as a binary age
v1 file with an X25519 recipient stanza and rejecting scrypt/passphrase files. The X25519 recipient
stanza contains an ephemeral share, not the owner's recipient, and age headers are anonymous and
MACed with the file key. Therefore the server can verify structure and recipient type, not that a
file decrypts under the specific configured recipient. That check happens when the owner decrypts
the downloaded pair locally. Header validation inspects at most the first 64 KiB of each file;
client-mode sidecar ciphertext is bounded to 320 KiB by the server.

## Streaming and partial reads

Age payloads are a sequence of 64 KiB plaintext chunks (64 KiB + 16-byte tag ciphertext chunks)
encrypted with ChaCha20-Poly1305 using a key derived from the file key and nonce. The final chunk
is marked as final; a truncated stream that never authenticates a final chunk is rejected.

The library deals only with binary age files. For full decryption, `DecryptedFile::copy_all`
streams and authenticates every chunk.

For ranges, `DecryptedFile` wraps a generic `Read + Seek` source in the `age` stream reader:

- `plaintext_len()` seeks to the ciphertext end, authenticates the final chunk and returns the
  plaintext length, restoring the source position. The header `BufReader` prefetches at most
  8 KiB. The upstream `age` reader decrypts only the last chunk (at most 64 KiB + 16-byte tag),
  but for plaintext lengths that are not exact multiples of 64 KiB it reads/decrypts that last
  chunk twice while resolving the end-relative seek (measured worst case roughly 139 KiB of
  ciphertext read per length probe). The final chunk can also be visited twice when it is part of
  a range.
- `read_exact_range(start, end, writer)` computes length, seeks the ciphertext to the start of
  the chunk containing `start`, decrypts only chunks intersecting the range and writes exactly
  the requested plaintext bytes. It does not traverse the ciphertext prefix, read the suffix, or
  buffer the whole file/range in memory. A range on a very large file costs O(range chunks + at
  most two final-chunk reads) and constant memory. Payloads of one block (64 KiB plaintext or less)
  are naturally the exception: the final chunk is the whole file, so any range decrypts that
  single block.
- Readers use a small `BufReader` directly over the binary file, never `ArmoredReader` (its seek
  implementation may scan the whole source to find the end of armored text).

Go's `age` exposes the same capability as `DecryptReaderAt` over an `io.ReaderAt`; Rust uses a
cursor-based `Read + Seek` stream. For one server response the semantics are equivalent.
The HTTPS layer holds one shared stream concurrency permit across sidecar decryption, opening,
sizing and the streaming worker, and wraps the synchronous reader into a bounded channel on that
worker for backpressure. Uploads, decrypted downloads and raw payload/metadata downloads share the
`MAX_CONCURRENT_STREAMS` limit (default 64); a raw response keeps its permit until the body finishes
or is dropped. A client disconnect is observed on the next channel send (within one chunk), at
which point the worker stops and releases its permit; it does not interrupt a chunk already
being decrypted.

Partial verification is limited by design: a ranged read authenticates the final chunk used for
sizing and the chunks it decrypts, not the omitted chunks.

## Memory and exposure

- Password buffers are handed to the server handlers inside `Zeroizing<String>` and dropped after
  derivation; derived key buffers and encoded secrets are zeroized.
- The server keeps derived identities in memory only while a server-mode vault unlock window is
  active, protected by process and OS boundaries. Lock/expiry removes the entry; process memory and
  core dumps remain sensitive while unlocked. Client-mode vaults never store an identity on the
  server.
- The server handles plaintext during server-mode uploads and decrypted downloads. Client mode
  handles only ciphertext on the server. Transport security (TLS), host hardening and filesystem
  access controls remain necessary in both modes.
- Metadata plaintext read is bounded to 256 KiB; client-mode metadata ciphertext to 320 KiB;
  server-mode multipart metadata input to 1024 fields and 512 KiB; non-file fields are bounded to
  64 KiB each; upload bodies are bounded by `MAX_UPLOAD_SIZE_BYTES`.

## Compatibility references

- Compatibility vectors and a vault generated with Age Inbox 0.1.0 (`age` 0.11.3) live in
  `crates/age-inbox/tests/` and must decrypt unchanged after dependency updates. Configs without
  `mode` continue to parse as server mode; client-mode fixtures use standard age keys and raw
  client-encrypted files.
- Range and seek expectations follow the C2SP age specification: 64 KiB chunks and final-chunk
  authentication for end-relative seeks.
