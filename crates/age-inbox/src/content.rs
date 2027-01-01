use age::x25519::{Identity, Recipient};
use age::{Decryptor, Encryptor};
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::error::InboxError;

/// Maximum accepted serialized metadata size in plaintext bytes.
pub const MAX_METADATA_BYTES: usize = 256 * 1024;
const COPY_CHUNK_SIZE: usize = 64 * 1024;
const HEADER_BUFFER_SIZE: usize = 8 * 1024;

/// Encrypts all bytes from `reader` for `recipient` into an age writer.
/// Returns the number of plaintext bytes read.
pub fn encrypt_reader_to_writer<R: Read + ?Sized, W: Write + ?Sized>(
    recipient: &Recipient,
    reader: &mut R,
    writer: &mut W,
) -> Result<u64, InboxError> {
    let encryptor = Encryptor::with_recipients(std::iter::once(recipient as &dyn age::Recipient))
        .map_err(|error| InboxError::Crypto(error.to_string()))?;
    let mut encrypted = encryptor.wrap_output(writer).map_err(InboxError::Io)?;
    let mut written = 0u64;
    let mut buffer = vec![0u8; COPY_CHUNK_SIZE];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        encrypted.write_all(&buffer[..read])?;
        written += read as u64;
    }
    encrypted.finish().map_err(InboxError::Io)?;
    Ok(written)
}

/// Decrypts an entire age file into `writer`, streaming with constant memory.
pub fn decrypt_age_file_to_writer<W: Write + ?Sized>(
    identity: &Identity,
    encrypted_path: &Path,
    writer: &mut W,
) -> Result<u64, InboxError> {
    let file = File::open(encrypted_path).map_err(map_open_error)?;
    let mut decrypted = DecryptedFile::new(file, identity)?;
    decrypted.copy_all(writer)
}

/// Decrypts the inclusive plaintext byte range `[start, end]` into `writer`.
pub fn decrypt_age_file_range_to_writer<W: Write + ?Sized>(
    identity: &Identity,
    encrypted_path: &Path,
    writer: &mut W,
    start: u64,
    end: u64,
) -> Result<u64, InboxError> {
    let file = File::open(encrypted_path).map_err(map_open_error)?;
    let mut decrypted = DecryptedFile::new(file, identity)?;
    decrypted.read_exact_range(start, end, writer)
}

fn map_open_error(error: io::Error) -> InboxError {
    if error.kind() == io::ErrorKind::NotFound {
        InboxError::FileNotFound
    } else {
        InboxError::Io(error)
    }
}

/// A decrypted age stream over a seekable source. Seeking moves the inner
/// reader over the ciphertext directly, so a ranged read does not decrypt the
/// omitted prefix of a binary age file.
pub struct DecryptedFile<R: Read + Seek> {
    reader: age::stream::StreamReader<BufReader<R>>,
}

impl<R: Read + Seek> DecryptedFile<R> {
    /// Reads and authenticates the age header from `source`.
    pub fn new(source: R, identity: &Identity) -> Result<Self, InboxError> {
        let buffered = BufReader::with_capacity(HEADER_BUFFER_SIZE, source);
        let decryptor = Decryptor::new_buffered(buffered)
            .map_err(|error| InboxError::Crypto(format!("invalid age header: {error}")))?;
        if decryptor.is_scrypt() {
            return Err(InboxError::UnsupportedPassphrase);
        }
        let reader = decryptor
            .decrypt(std::iter::once(identity as &dyn age::Identity))
            .map_err(|error| InboxError::Crypto(format!("cannot decrypt payload: {error}")))?;
        Ok(Self { reader })
    }

    /// Returns the plaintext length after authenticating the final age chunk.
    pub fn plaintext_len(&mut self) -> Result<u64, InboxError> {
        self.reader.seek(SeekFrom::End(0)).map_err(map_stream_error)
    }

    /// Streams the entire plaintext to `writer`, authenticating every chunk.
    pub fn copy_all<W: Write + ?Sized>(&mut self, writer: &mut W) -> Result<u64, InboxError> {
        self.reader
            .seek(SeekFrom::Start(0))
            .map_err(map_stream_error)?;
        let mut total = 0u64;
        let mut buffer = vec![0u8; COPY_CHUNK_SIZE];
        loop {
            let read = match self.reader.read(&mut buffer) {
                Ok(read) => read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(map_read_error(&error)),
            };
            if read == 0 {
                break;
            }
            writer.write_all(&buffer[..read]).map_err(InboxError::Io)?;
            total += read as u64;
        }
        Ok(total)
    }

    /// Streams exactly the inclusive plaintext range `[start, end]`.
    /// The final chunk is authenticated to determine the length, and only the
    /// chunks intersecting the requested range are decrypted.
    pub fn read_exact_range<W: Write + ?Sized>(
        &mut self,
        start: u64,
        end: u64,
        writer: &mut W,
    ) -> Result<u64, InboxError> {
        if end < start {
            return Err(InboxError::InvalidRange);
        }
        let total = self.plaintext_len()?;
        if total == 0 || start >= total || end >= total {
            return Err(InboxError::InvalidRange);
        }
        let expected = end - start + 1;
        self.reader
            .seek(SeekFrom::Start(start))
            .map_err(map_stream_error)?;
        let mut remaining = expected;
        let mut buffer = vec![0u8; COPY_CHUNK_SIZE];
        let mut copied = 0u64;
        while remaining > 0 {
            let want = remaining.min(buffer.len() as u64) as usize;
            let read = match self.reader.read(&mut buffer[..want]) {
                Ok(read) => read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(map_read_error(&error)),
            };
            if read == 0 {
                return Err(InboxError::UnexpectedEof {
                    expected,
                    actual: copied,
                });
            }
            writer.write_all(&buffer[..read]).map_err(InboxError::Io)?;
            remaining -= read as u64;
            copied += read as u64;
        }
        Ok(copied)
    }

    /// Reads the complete plaintext into memory, rejecting payloads larger
    /// than `limit` bytes. Used for small metadata sidecars.
    pub fn read_all_limited(&mut self, limit: usize) -> Result<Vec<u8>, InboxError> {
        self.reader
            .seek(SeekFrom::Start(0))
            .map_err(map_stream_error)?;
        let mut data = Vec::new();
        let mut buffer = [0u8; 8 * 1024];
        loop {
            let read = match self.reader.read(&mut buffer) {
                Ok(read) => read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(map_read_error(&error)),
            };
            if read == 0 {
                break;
            }
            if data.len().saturating_add(read) > limit {
                return Err(InboxError::MetadataTooLarge { limit });
            }
            data.extend_from_slice(&buffer[..read]);
        }
        Ok(data)
    }
}

impl DecryptedFile<File> {
    /// Opens a binary age file for random-access decryption.
    pub fn open(encrypted_path: &Path, identity: &Identity) -> Result<Self, InboxError> {
        let file = File::open(encrypted_path).map_err(map_open_error)?;
        Self::new(file, identity)
    }
}

fn map_stream_error(error: io::Error) -> InboxError {
    match error.kind() {
        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => {
            InboxError::Crypto(format!("invalid or truncated age stream: {error}"))
        }
        _ => InboxError::Io(error),
    }
}

fn map_read_error(error: &io::Error) -> InboxError {
    match error.kind() {
        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => {
            InboxError::Crypto(format!("invalid age ciphertext: {error}"))
        }
        _ => InboxError::Io(io::Error::new(error.kind(), error.to_string())),
    }
}
