#![allow(deprecated)]
use age_inbox::content::{
    decrypt_age_file_range_to_writer, decrypt_age_file_to_writer, encrypt_reader_to_writer,
    DecryptedFile,
};
use age_inbox::crypto::derive_keys;
use age_inbox::error::InboxError;
use std::io::{self, Cursor, Read, Seek, SeekFrom};

fn encrypt_bytes(recipient: &age::x25519::Recipient, plaintext: &[u8]) -> Vec<u8> {
    let mut encrypted = Vec::new();
    let mut source = plaintext;
    encrypt_reader_to_writer(recipient, &mut source, &mut encrypted).unwrap();
    encrypted
}

#[test]
fn ranges_span_chunk_boundaries_and_accept_chunk_aligned_starts() {
    let keys = derive_keys("pw", "v").unwrap();
    let plaintext: Vec<u8> = (0..150_000u32)
        .map(|i| ((i * 13 + 5) % 251) as u8)
        .collect();
    let ciphertext = encrypt_bytes(&keys.recipient, &plaintext);
    for (start, end) in [
        (0u64, 0u64),
        (65_535, 65_536),
        (65_536, 131_071),
        (65_536, 65_536),
        (131_071, 131_072),
        (149_990, 149_999),
    ] {
        let mut decrypted =
            DecryptedFile::new(Cursor::new(ciphertext.clone()), &keys.identity).unwrap();
        let mut output = Vec::new();
        let written = decrypted.read_exact_range(start, end, &mut output).unwrap();
        assert_eq!(written, end - start + 1);
        assert_eq!(output, plaintext[start as usize..=end as usize]);
    }
}

#[test]
fn encryption_roundtrip_covers_empty_single_and_multiblock_payloads() {
    let keys = derive_keys("pw", "v").unwrap();
    let dir = tempfile::tempdir().unwrap();
    for (name, size) in [
        ("empty", 0usize),
        ("one", 1),
        ("chunk", 65_536),
        ("chunk-plus", 65_537),
        ("multi", 200_000),
    ] {
        let plaintext: Vec<u8> = (0..size).map(|i| ((i * 17 + 3) % 251) as u8).collect();
        let path = dir.path().join(name);
        let mut file = std::fs::File::create(&path).unwrap();
        let mut source = plaintext.as_slice();
        assert_eq!(
            encrypt_reader_to_writer(&keys.recipient, &mut source, &mut file).unwrap(),
            size as u64
        );
        drop(file);
        let mut decoded = Vec::new();
        assert_eq!(
            decrypt_age_file_to_writer(&keys.identity, &path, &mut decoded).unwrap(),
            size as u64
        );
        assert_eq!(decoded, plaintext);
        if size > 0 {
            for (start, end) in [
                (0, 0),
                (size as u64 - 1, size as u64 - 1),
                ((size / 2) as u64, (size / 2) as u64 + 4),
            ] {
                if end < size as u64 {
                    let mut ranged = Vec::new();
                    decrypt_age_file_range_to_writer(
                        &keys.identity,
                        &path,
                        &mut ranged,
                        start,
                        end,
                    )
                    .unwrap();
                    assert_eq!(ranged, plaintext[start as usize..=end as usize]);
                }
            }
        }
    }
    let _ = 0;
    let wrong = derive_keys("other", "v").unwrap();
    let path = dir.path().join("multi");
    assert!(decrypt_age_file_to_writer(&wrong.identity, &path, &mut Vec::new()).is_err());
}

#[test]
fn out_of_bounds_ranges_and_truncated_streams_are_reported() {
    let keys = derive_keys("pw", "v").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let plaintext: Vec<u8> = (0..70_000u32).map(|i| (i % 253) as u8).collect();
    let path = dir.path().join("payload.age");
    let mut file = std::fs::File::create(&path).unwrap();
    encrypt_reader_to_writer(&keys.recipient, &mut plaintext.as_slice(), &mut file).unwrap();
    drop(file);
    for (start, end) in [(10, 9), (70_000, 70_000), (0, 70_000), (u64::MAX, u64::MAX)] {
        let result =
            decrypt_age_file_range_to_writer(&keys.identity, &path, &mut Vec::new(), start, end);
        assert!(
            matches!(result, Err(InboxError::InvalidRange)),
            "{start}-{end}"
        );
    }
    let empty_path = dir.path().join("empty.age");
    let mut empty = std::fs::File::create(&empty_path).unwrap();
    encrypt_reader_to_writer(&keys.recipient, &mut &b""[..], &mut empty).unwrap();
    drop(empty);
    assert!(matches!(
        decrypt_age_file_range_to_writer(&keys.identity, &empty_path, &mut Vec::new(), 0, 0),
        Err(InboxError::InvalidRange)
    ));
    let mut empty_out = Vec::new();
    assert_eq!(
        decrypt_age_file_to_writer(&keys.identity, &empty_path, &mut empty_out).unwrap(),
        0
    );

    let ciphertext = std::fs::read(&path).unwrap();
    for truncated_len in [ciphertext.len() - 1, ciphertext.len() - 44, 5] {
        let truncated_path = dir.path().join(format!("truncated-{truncated_len}.age"));
        std::fs::write(&truncated_path, &ciphertext[..truncated_len]).unwrap();
        assert!(
            decrypt_age_file_to_writer(&keys.identity, &truncated_path, &mut Vec::new()).is_err()
        );
        assert!(matches!(
            DecryptedFile::open(&truncated_path, &keys.identity)
                .and_then(|mut file| file.plaintext_len()),
            Err(InboxError::Crypto(_))
        ));
    }
}

struct TrackingReader {
    inner: Cursor<Vec<u8>>,
    bytes_read: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl Read for TrackingReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.inner.read(buffer)?;
        self.bytes_read
            .fetch_add(read as u64, std::sync::atomic::Ordering::SeqCst);
        Ok(read)
    }
}

impl Seek for TrackingReader {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.inner.seek(position)
    }
}

#[test]
fn ranged_decryption_touches_bounded_bytes_of_a_large_file() {
    let keys = derive_keys("pw", "v").unwrap();
    let size = 2 * 1024 * 1024usize;
    let plaintext: Vec<u8> = (0..size as u32)
        .map(|i| ((i * 29 + 1) % 251) as u8)
        .collect();
    let ciphertext = encrypt_bytes(&keys.recipient, &plaintext);
    let total_ciphertext = ciphertext.len() as u64;
    let counter = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let reader = TrackingReader {
        inner: Cursor::new(ciphertext),
        bytes_read: counter.clone(),
    };
    let mut decrypted = DecryptedFile::new(reader, &keys.identity).unwrap();

    let start = size as u64 - 4_096;
    let end = start + 4_095;
    let mut output = Vec::new();
    decrypted.read_exact_range(start, end, &mut output).unwrap();
    assert_eq!(output, plaintext[start as usize..=end as usize]);
    let touched = counter.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        touched < 200 * 1024,
        "range read touched {touched} bytes of {total_ciphertext}; it must not read the whole ciphertext"
    );

    // A full copy still authenticates every block and returns the payload.
    let mut full = Vec::new();
    decrypted.copy_all(&mut full).unwrap();
    assert_eq!(full.len(), size);
    assert_eq!(full, plaintext);
    assert!(counter.load(std::sync::atomic::Ordering::SeqCst) >= total_ciphertext);
}

#[test]
fn ranged_decryption_is_bounded_for_middle_start_and_non_multiple_lengths() {
    let keys = derive_keys("pw", "v").unwrap();
    // Deliberately not a multiple of the 64 KiB age chunk size.
    let size = 2 * 1024 * 1024 + 1_000;
    let plaintext: Vec<u8> = (0..size as u32)
        .map(|i| ((i * 7 + 3) % 251) as u8)
        .collect();
    let ciphertext = encrypt_bytes(&keys.recipient, &plaintext);
    let total_ciphertext = ciphertext.len() as u64;
    let cases: [(u64, u64); 3] = [
        (0, 3),
        (1_048_577, 1_048_588),
        (size as u64 - 4_096, size as u64 - 1),
    ];
    for (start, end) in cases {
        let counter = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let reader = TrackingReader {
            inner: Cursor::new(ciphertext.clone()),
            bytes_read: counter.clone(),
        };
        let mut decrypted = DecryptedFile::new(reader, &keys.identity).unwrap();
        let mut output = Vec::new();
        decrypted.read_exact_range(start, end, &mut output).unwrap();
        assert_eq!(output, plaintext[start as usize..=end as usize]);
        let touched = counter.load(std::sync::atomic::Ordering::SeqCst);
        assert!(
            touched < 300 * 1024 && touched < total_ciphertext / 4,
            "range {start}-{end} touched {touched} bytes of {total_ciphertext}; expected bounded reads"
        );
    }
}
