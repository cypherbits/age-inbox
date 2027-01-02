#![cfg(feature = "storage-json")]
#![allow(deprecated)]
use age_inbox::config::VaultMode;
use age_inbox::config::{read_vault_config_file, VaultPermissions};
use age_inbox::content::{
    decrypt_age_file_range_to_writer, decrypt_age_file_to_writer, encrypt_reader_to_writer,
};
use age_inbox::crypto::derive_keys;
use age_inbox::error::InboxError;
use age_inbox::metadata::{decrypt_metadata_file, encrypt_metadata_to_writer, FileMetadata};
use age_inbox::vault::{
    create_client_vault, create_vault, publish_encrypted_upload, publish_upload, unlock_vault,
    UploadStaging,
};
use std::io::{Cursor, Write};
use std::sync::{Arc, Barrier};

#[test]
fn concurrent_creates_have_exactly_one_winner() {
    let dir = tempfile::tempdir().unwrap();
    let barrier = Arc::new(Barrier::new(6));
    let mut handles = Vec::new();
    for index in 0..6 {
        let root = dir.path().to_path_buf();
        let barrier = barrier.clone();
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            create_vault(
                &root,
                "race-vault",
                &format!("password-{index}"),
                VaultPermissions::default(),
            )
        }));
    }
    let results: Vec<_> = handles
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .collect();
    let winners: Vec<_> = results
        .iter()
        .filter_map(|result| result.as_ref().ok())
        .collect();
    assert_eq!(winners.len(), 1, "exactly one create must win");
    let losers = results
        .iter()
        .filter(|result| matches!(result, Err(InboxError::VaultExists)))
        .count();
    assert_eq!(losers, 5);
    let vault_dir = dir.path().join("race-vault");
    let config = read_vault_config_file(&vault_dir).unwrap();
    assert_eq!(config.public_key, winners[0].public_key);
    // The config must match the password of the winner, not an overwritten one.
    let found = (0..6).any(|index| {
        unlock_vault(dir.path(), "race-vault", &format!("password-{index}"))
            .map(|identity| identity.to_public().to_string() == winners[0].public_key)
            .unwrap_or(false)
    });
    assert!(found);
    let names: Vec<_> = std::fs::read_dir(&vault_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(names, vec![".inbox-age.config".to_string()]);
}

#[test]
fn publish_upload_roundtrips_payload_and_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let created = create_vault(dir.path(), "vault", "pw", VaultPermissions::default()).unwrap();
    let vault_dir = dir.path().join("vault");
    let identity = unlock_vault(dir.path(), "vault", "pw").unwrap();
    assert_eq!(identity.to_public().to_string(), created.public_key);
    assert!(matches!(
        unlock_vault(dir.path(), "vault", "wrong"),
        Err(InboxError::InvalidPassword)
    ));
    let recipient: age::x25519::Recipient = created.public_key.parse().unwrap();
    let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let metadata = FileMetadata {
        filename: Some("report.bin".into()),
        origin: Some("test".into()),
        filesize: Some(payload.len() as u64),
        extended: Default::default(),
    };
    let published = publish_upload(
        &vault_dir,
        Some("year/2026"),
        &recipient,
        &metadata,
        &mut Cursor::new(&payload),
    )
    .unwrap();
    assert_eq!(published.plaintext_size, payload.len() as u64);
    assert!(published.relative_path.starts_with("year/2026/drop-"));
    let payload_path = vault_dir.join(&published.relative_path);
    assert!(payload_path.is_file());
    let mut decoded = Vec::new();
    decrypt_age_file_to_writer(&identity, &payload_path, &mut decoded).unwrap();
    assert_eq!(decoded, payload);
    let sidecar = age_inbox::paths::metadata_sidecar_for(&payload_path).unwrap();
    assert_eq!(
        decrypt_metadata_file(&identity, &sidecar).unwrap(),
        metadata
    );

    let mut range = Vec::new();
    decrypt_age_file_range_to_writer(&identity, &payload_path, &mut range, 65_530, 65_542).unwrap();
    assert_eq!(range, payload[65_530..=65_542]);
}

#[test]
fn staging_drop_and_publish_failure_clean_temporary_files() {
    let dir = tempfile::tempdir().unwrap();
    create_vault(dir.path(), "vault", "pw", VaultPermissions::default()).unwrap();
    let vault_dir = dir.path().join("vault");
    let keys = derive_keys("pw", "vault").unwrap();

    // Dropping an unfinished upload cleans both temporary files.
    {
        let mut staging = UploadStaging::create(&vault_dir, None, &keys.recipient).unwrap();
        staging.write_payload(&mut Cursor::new(b"partial")).unwrap();
        let names = entry_names(&vault_dir);
        assert_eq!(
            names.iter().filter(|name| name.ends_with(".tmp")).count(),
            2
        );
    }
    assert!(entry_names(&vault_dir)
        .iter()
        .all(|name| !name.ends_with(".tmp")));

    // If the final payload path is occupied after staging starts, publishing
    // must fail without overwriting it and must roll back the sidecar.
    let mut staging = UploadStaging::create(&vault_dir, None, &keys.recipient).unwrap();
    staging
        .write_payload(&mut Cursor::new(b"new payload"))
        .unwrap();
    let names = entry_names(&vault_dir);
    let payload_tmp = names
        .iter()
        .find(|name| name.ends_with(".age.tmp"))
        .unwrap();
    let final_payload = vault_dir.join(payload_tmp.trim_end_matches(".tmp"));
    let final_sidecar = age_inbox::paths::metadata_sidecar_for(&final_payload).unwrap();
    std::fs::write(&final_payload, b"pre-existing blocker").unwrap();
    let error = staging
        .finish(&FileMetadata {
            filename: Some("x.txt".into()),
            ..Default::default()
        })
        .unwrap_err();
    assert!(matches!(error, InboxError::Io(_)));
    assert_eq!(
        std::fs::read(&final_payload).unwrap(),
        b"pre-existing blocker"
    );
    assert!(!final_sidecar.exists());
    let names = entry_names(&vault_dir);
    assert!(names.iter().all(|name| !name.ends_with(".tmp")));
    assert_eq!(
        names
            .iter()
            .filter(|name| name.ends_with(".meta.age"))
            .count(),
        0
    );
}

#[test]
fn oversized_metadata_fails_without_publishing_anything() {
    let dir = tempfile::tempdir().unwrap();
    create_vault(dir.path(), "vault", "pw", VaultPermissions::default()).unwrap();
    let vault_dir = dir.path().join("vault");
    let keys = derive_keys("pw", "vault").unwrap();
    let mut metadata = FileMetadata {
        filename: Some("x.txt".into()),
        ..Default::default()
    };
    metadata.extended.insert(
        "blob".into(),
        serde_json::Value::String("x".repeat(age_inbox::content::MAX_METADATA_BYTES)),
    );
    let error = publish_upload(
        &vault_dir,
        None,
        &keys.recipient,
        &metadata,
        &mut Cursor::new(b"data"),
    )
    .unwrap_err();
    assert!(matches!(error, InboxError::MetadataTooLarge { .. }));
    let names = entry_names(&vault_dir);
    assert_eq!(names, vec![".inbox-age.config".to_string()]);
}

#[test]
fn invalid_or_escaping_subdirectories_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    create_vault(dir.path(), "vault", "pw", VaultPermissions::default()).unwrap();
    let vault_dir = dir.path().join("vault");
    let keys = derive_keys("pw", "vault").unwrap();
    for subdir in [
        "/absolute",
        "../escape",
        "a//b",
        "a/./b",
        "a\\b",
        "CON",
        "folder/",
    ] {
        let result = publish_upload(
            &vault_dir,
            Some(subdir),
            &keys.recipient,
            &FileMetadata::default(),
            &mut Cursor::new(b"data"),
        );
        assert!(
            matches!(result, Err(InboxError::InvalidSubpath)),
            "accepted: {subdir}"
        );
    }
    assert_eq!(
        entry_names(&vault_dir),
        vec![".inbox-age.config".to_string()]
    );
}

#[test]
fn encrypted_upload_roundtrips_without_server_identity() {
    let dir = tempfile::tempdir().unwrap();
    let identity = age::x25519::Identity::generate();
    let public_key = identity.to_public().to_string();
    let created = create_client_vault(
        dir.path(),
        "client-vault",
        &public_key,
        VaultPermissions::default(),
    )
    .unwrap();
    assert_eq!(created.public_key, public_key);
    let vault_dir = dir.path().join("client-vault");
    let config = read_vault_config_file(&vault_dir).unwrap();
    assert_eq!(config.mode, VaultMode::Client);
    assert!(matches!(
        unlock_vault(dir.path(), "client-vault", "pw"),
        Err(InboxError::ClientEncryptedVault)
    ));

    let recipient: age::x25519::Recipient = public_key.parse().unwrap();
    let payload: Vec<u8> = (0..150_000u32).map(|i| (i % 251) as u8).collect();
    let metadata = FileMetadata {
        filename: Some("report.bin".into()),
        origin: Some("client".into()),
        filesize: Some(payload.len() as u64),
        extended: Default::default(),
    };
    let mut encrypted_payload = Vec::new();
    encrypt_reader_to_writer(&recipient, &mut payload.as_slice(), &mut encrypted_payload).unwrap();
    let mut encrypted_metadata = Vec::new();
    encrypt_metadata_to_writer(&recipient, &metadata, &mut encrypted_metadata).unwrap();
    assert!(encrypted_payload.len() > 64 * 1024);

    let published = publish_encrypted_upload(
        &vault_dir,
        Some("inbox"),
        &mut encrypted_payload.as_slice(),
        &mut encrypted_metadata.as_slice(),
    )
    .unwrap();
    assert_eq!(published.ciphertext_size, encrypted_payload.len() as u64);
    assert!(published.relative_path.starts_with("inbox/drop-"));
    let payload_path = vault_dir.join(&published.relative_path);
    let sidecar = age_inbox::paths::metadata_sidecar_for(&payload_path).unwrap();
    assert_eq!(std::fs::read(&payload_path).unwrap(), encrypted_payload);
    assert_eq!(std::fs::read(&sidecar).unwrap(), encrypted_metadata);

    let mut decoded = Vec::new();
    decrypt_age_file_to_writer(&identity, &payload_path, &mut decoded).unwrap();
    assert_eq!(decoded, payload);
    assert_eq!(
        decrypt_metadata_file(&identity, &sidecar).unwrap(),
        metadata
    );
}

#[test]
fn encrypted_upload_rejects_invalid_age_files_and_cleans_temporaries() {
    let dir = tempfile::tempdir().unwrap();
    let identity = age::x25519::Identity::generate();
    let public_key = identity.to_public().to_string();
    let recipient: age::x25519::Recipient = public_key.parse().unwrap();
    create_client_vault(
        dir.path(),
        "client-vault",
        &public_key,
        VaultPermissions::default(),
    )
    .unwrap();
    let vault_dir = dir.path().join("client-vault");
    let mut encrypted_metadata = Vec::new();
    encrypt_metadata_to_writer(
        &recipient,
        &FileMetadata {
            filename: Some("x.txt".into()),
            ..Default::default()
        },
        &mut encrypted_metadata,
    )
    .unwrap();
    let mut encrypted_payload = Vec::new();
    encrypt_reader_to_writer(
        &recipient,
        &mut b"payload".as_slice(),
        &mut encrypted_payload,
    )
    .unwrap();

    for (payload, metadata) in [
        (&b"plaintext"[..], encrypted_metadata.as_slice()),
        (encrypted_payload.as_slice(), &b"plaintext"[..]),
    ] {
        let mut payload_reader = payload;
        let mut metadata_reader = metadata;
        let error =
            publish_encrypted_upload(&vault_dir, None, &mut payload_reader, &mut metadata_reader)
                .unwrap_err();
        assert!(matches!(error, InboxError::InvalidEncryptedFile(_)));
        assert_eq!(
            entry_names(&vault_dir),
            vec![".inbox-age.config".to_string()]
        );
    }
}

#[test]
fn encrypted_upload_rejects_age_header_beyond_inspection_limit() {
    let dir = tempfile::tempdir().unwrap();
    let identity = age::x25519::Identity::generate();
    let public_key = identity.to_public().to_string();
    create_client_vault(
        dir.path(),
        "client-vault",
        &public_key,
        VaultPermissions::default(),
    )
    .unwrap();
    let vault_dir = dir.path().join("client-vault");
    let recipient: age::x25519::Recipient = public_key.parse().unwrap();

    let recipients = vec![recipient.clone(); 800];
    let encryptor = age::Encryptor::with_recipients(
        recipients
            .iter()
            .map(|recipient| recipient as &dyn age::Recipient),
    )
    .unwrap();
    let mut huge_header_payload = Vec::new();
    {
        let mut writer = encryptor.wrap_output(&mut huge_header_payload).unwrap();
        writer.write_all(b"payload").unwrap();
        writer.finish().unwrap();
    }
    assert!(huge_header_payload.len() > 64 * 1024);
    let mut encrypted_metadata = Vec::new();
    encrypt_metadata_to_writer(
        &recipient,
        &FileMetadata::default(),
        &mut encrypted_metadata,
    )
    .unwrap();

    let mut payload_reader = huge_header_payload.as_slice();
    let mut metadata_reader = encrypted_metadata.as_slice();
    let error =
        publish_encrypted_upload(&vault_dir, None, &mut payload_reader, &mut metadata_reader)
            .unwrap_err();
    assert!(matches!(error, InboxError::InvalidEncryptedFile(_)));
    assert_eq!(
        entry_names(&vault_dir),
        vec![".inbox-age.config".to_string()]
    );
}

fn entry_names(dir: &std::path::Path) -> Vec<String> {
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    names.sort();
    names
}

#[test]
fn duplicate_create_fails_before_touching_existing_vault() {
    let dir = tempfile::tempdir().unwrap();
    create_vault(
        dir.path(),
        "existing",
        "first-password",
        VaultPermissions::default(),
    )
    .unwrap();
    let config_path = dir.path().join("existing").join(".inbox-age.config");
    let original = std::fs::read(&config_path).unwrap();
    let error = create_vault(
        dir.path(),
        "existing",
        "second-password",
        VaultPermissions {
            allow_delete: false,
            ..VaultPermissions::default()
        },
    )
    .unwrap_err();
    assert!(matches!(error, InboxError::VaultExists));
    assert_eq!(std::fs::read(&config_path).unwrap(), original);

    // Any pre-existing directory entry is also a conflict, even if it is not
    // a valid vault yet.
    std::fs::create_dir(dir.path().join("plain-dir")).unwrap();
    let error =
        create_vault(dir.path(), "plain-dir", "pw", VaultPermissions::default()).unwrap_err();
    assert!(matches!(error, InboxError::VaultExists));
    assert!(std::fs::read_dir(dir.path().join("plain-dir"))
        .unwrap()
        .next()
        .is_none());
}
