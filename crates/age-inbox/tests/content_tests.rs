#![cfg(feature = "storage-json")]
use age_inbox::crypto::derive_keys;
use age_inbox::error::InboxError;
use age_inbox::metadata::{
    decrypt_metadata_file, encrypt_metadata_file, parse_metadata, serialize_metadata, FileMetadata,
};
use std::io::Cursor;
use std::path::Path;

#[test]
fn legacy_sidecar_without_filesize_still_decrypts() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/legacy-vault");
    let vaults_dir = fixture.parent().unwrap();
    let identity =
        age_inbox::vault::unlock_vault(vaults_dir, "legacy-vault", "compatibility-password")
            .expect("fixture password verifies");
    let metadata = decrypt_metadata_file(&identity, &fixture.join("drop-nosize.meta.age"))
        .expect("sidecar without filesize is valid");
    assert_eq!(metadata.filename.as_deref(), Some("no-size.txt"));
    assert_eq!(metadata.filesize, None);

    let mut payload = Vec::new();
    age_inbox::content::decrypt_age_file_to_writer(
        &identity,
        &fixture.join("drop-nosize.age"),
        &mut payload,
    )
    .unwrap();
    assert_eq!(payload, b"sidecar without recorded size");
}

#[test]
fn older_version_fixture_decrypts_payload_metadata_and_ranges() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/legacy-vault");
    let config = age_inbox::config::read_vault_config_file(&fixture).unwrap();
    assert!(config.permissions.allow_subfolders);
    let vaults_dir = fixture.parent().unwrap();
    let identity =
        age_inbox::vault::unlock_vault(vaults_dir, "legacy-vault", "compatibility-password")
            .expect("legacy vault unlocks with the same key");
    let metadata = decrypt_metadata_file(
        &identity,
        &fixture.join("drop-legacy0000000000000000000000001.meta.age"),
    )
    .unwrap();
    assert_eq!(metadata.filename.as_deref(), Some("legacy-report.bin"));
    assert_eq!(metadata.origin.as_deref(), Some("legacy-client"));
    assert_eq!(metadata.filesize, Some(70_000));
    assert_eq!(
        metadata.extended.get("tag"),
        Some(&serde_json::json!("from-0.11"))
    );

    let expected: Vec<u8> = (0..70_000u32).map(|i| ((i * 31 + 7) % 251) as u8).collect();
    let path = fixture.join("drop-legacy0000000000000000000000001.age");
    let mut full = Vec::new();
    age_inbox::content::decrypt_age_file_to_writer(&identity, &path, &mut full).unwrap();
    assert_eq!(full, expected);

    for (start, end) in [(0, 0), (65_535, 65_536), (65_536, 65_536), (69_000, 69_999)] {
        let mut slice = Vec::new();
        age_inbox::content::decrypt_age_file_range_to_writer(
            &identity, &path, &mut slice, start, end,
        )
        .unwrap();
        assert_eq!(slice, expected[start as usize..=end as usize]);
    }
}

#[test]
fn metadata_roundtrip_and_reserved_fields() {
    let keys = derive_keys("pw", "v").unwrap();
    let mut metadata = FileMetadata {
        filename: Some("informe-ñ.txt".to_string()),
        origin: Some("web".to_string()),
        filesize: Some(42),
        extended: Default::default(),
    };
    metadata
        .extended
        .insert("custom".into(), serde_json::json!({"a": 1}));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("x.meta.age");
    encrypt_metadata_file(&keys.recipient, &metadata, &path).unwrap();
    let decoded = decrypt_metadata_file(&keys.identity, &path).unwrap();
    assert_eq!(decoded, metadata);

    for reserved in ["filename", "origin", "filesize"] {
        let mut bad = FileMetadata::default();
        bad.extended
            .insert(reserved.into(), serde_json::json!("nope"));
        assert!(matches!(
            serialize_metadata(&bad),
            Err(InboxError::InvalidMetadata(_))
        ));
    }
    let empty_name = FileMetadata {
        filename: Some("  ".into()),
        ..Default::default()
    };
    assert!(matches!(
        serialize_metadata(&empty_name),
        Err(InboxError::InvalidMetadata(_))
    ));

    let invalid_json = parse_metadata(b"not json");
    assert!(matches!(invalid_json, Err(InboxError::Serialize(_))));
}

#[test]
fn metadata_over_size_limit_is_rejected_on_write_and_read() {
    let keys = derive_keys("pw", "v").unwrap();
    let mut metadata = FileMetadata {
        filename: Some("big.txt".into()),
        ..Default::default()
    };
    metadata.extended.insert(
        "blob".into(),
        serde_json::Value::String("x".repeat(age_inbox::content::MAX_METADATA_BYTES)),
    );
    assert!(matches!(
        serialize_metadata(&metadata),
        Err(InboxError::MetadataTooLarge { .. })
    ));

    // Bypass the helper to create an oversized plaintext sidecar and verify
    // the reader enforces the same bound before parsing.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("oversized.meta.age");
    let oversized = format!(
        "{{\"filename\":\"{}\"}}",
        "a".repeat(age_inbox::content::MAX_METADATA_BYTES + 100)
    );
    let mut source = Cursor::new(oversized.into_bytes());
    let mut file = std::fs::File::create(&path).unwrap();
    age_inbox::content::encrypt_reader_to_writer(&keys.recipient, &mut source, &mut file).unwrap();
    drop(file);
    assert!(matches!(
        decrypt_metadata_file(&keys.identity, &path),
        Err(InboxError::MetadataTooLarge { .. })
    ));
}
