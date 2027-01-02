#![cfg(feature = "storage-json")]
use age_inbox::config::VaultPermissions;
use age_inbox::crypto::derive_keys;
use age_inbox::error::InboxError;
use age_inbox::paths::{is_valid_name, is_valid_subpath, metadata_sidecar_for};
use age_inbox::storage::{
    delete_payload, list_payloads, resolve_payload, resolve_sidecar, VaultRoot,
};
use age_inbox::vault::{create_vault, publish_upload};
use std::io::Cursor;

#[test]
fn portable_names_and_subpaths_reject_platform_traversal_and_reserved_forms() {
    for valid in ["vault", "my-vault_2", "bóveda", "file.name"] {
        assert!(is_valid_name(valid), "{valid}");
    }
    for invalid in [
        "",
        ".",
        "..",
        "a/b",
        "a\\b",
        "C:",
        "CON",
        "con.txt",
        "nul ",
        "trailing.",
        "bad*name",
        "a\nb",
    ] {
        assert!(!is_valid_name(invalid), "{invalid}");
    }
    for valid in ["folder/file.age", "a/b/c", "ñ/文件.txt"] {
        assert!(is_valid_subpath(valid), "{valid}");
    }
    for invalid in [
        "",
        "/leading",
        "trailing/",
        "a//b",
        "./a",
        "a/../b",
        "a\\b",
        "a/CON/b",
        "a/trailing.",
        "a?b",
    ] {
        assert!(!is_valid_subpath(invalid), "{invalid}");
    }
}

#[test]
fn sidecar_naming_only_removes_one_age_suffix() {
    assert_eq!(
        metadata_sidecar_for(std::path::Path::new("dir/file.age")),
        Some(std::path::PathBuf::from("dir/file.meta.age"))
    );
    assert_eq!(
        metadata_sidecar_for(std::path::Path::new("dir/file.age.age")),
        Some(std::path::PathBuf::from("dir/file.age.meta.age"))
    );
    assert_eq!(
        metadata_sidecar_for(std::path::Path::new("file.meta.age")),
        None
    );
    assert_eq!(metadata_sidecar_for(std::path::Path::new("file.txt")), None);
}

#[test]
fn storage_lists_only_payloads_and_deletes_payload_with_sidecar() {
    let dir = tempfile::tempdir().unwrap();
    create_vault(dir.path(), "vault", "pw", VaultPermissions::default()).unwrap();
    let vault_dir = dir.path().join("vault");
    let keys = derive_keys("pw", "vault").unwrap();
    let published = publish_upload(
        &vault_dir,
        Some("nested"),
        &keys.recipient,
        &age_inbox::metadata::FileMetadata {
            filename: Some("a.txt".into()),
            ..Default::default()
        },
        &mut Cursor::new(b"a"),
    )
    .unwrap();
    std::fs::write(vault_dir.join("ignored.txt"), b"not an age file").unwrap();
    std::fs::write(vault_dir.join(".hidden.age"), b"hidden").unwrap();
    assert_eq!(
        list_payloads(&vault_dir).unwrap(),
        vec![published.relative_path.clone()]
    );

    let payload = resolve_payload(&vault_dir, &published.relative_path).unwrap();
    let sidecar = resolve_sidecar(&vault_dir, &payload).unwrap().unwrap();
    assert!(sidecar.exists());

    let root = VaultRoot::open(&vault_dir).unwrap();
    assert_eq!(
        root.list_payloads().unwrap(),
        vec![published.relative_path.clone()]
    );
    let resolved = root.resolve_payload(&published.relative_path).unwrap();
    assert_eq!(resolved.path, payload);
    assert_eq!(
        resolved.ciphertext_size,
        std::fs::metadata(&payload).unwrap().len()
    );
    assert_eq!(
        root.resolve_sidecar(&resolved.path).unwrap(),
        Some(sidecar.clone())
    );
    assert!(matches!(
        resolve_payload(&vault_dir, "nested/drop-x.meta.age"),
        Err(InboxError::InvalidPayloadPath)
    ));
    assert!(matches!(
        resolve_payload(&vault_dir, "../vault/nested/x.age"),
        Err(InboxError::InvalidSubpath)
    ));
    assert!(matches!(
        resolve_payload(&vault_dir, "missing.age"),
        Err(InboxError::FileNotFound)
    ));
    assert!(matches!(
        delete_payload(
            &vault_dir,
            &format!(
                "{}.meta.age",
                published.relative_path.trim_end_matches(".age")
            )
        ),
        Err(InboxError::InvalidPayloadPath)
    ));
    delete_payload(&vault_dir, &published.relative_path).unwrap();
    assert!(!payload.exists());
    assert!(!sidecar.exists());
    assert!(list_payloads(&vault_dir).unwrap().is_empty());
}

#[cfg(unix)]
#[test]
fn symlinks_cannot_escape_the_vault() {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    create_vault(root.path(), "vault", "pw", VaultPermissions::default()).unwrap();
    let vault_dir = root.path().join("vault");
    std::fs::write(outside.path().join("secret.age"), b"outside payload").unwrap();
    std::fs::write(outside.path().join("secret.meta.age"), b"outside meta").unwrap();
    symlink(
        outside.path().join("secret.age"),
        vault_dir.join("linked.age"),
    )
    .unwrap();
    assert!(matches!(
        resolve_payload(&vault_dir, "linked.age"),
        Err(InboxError::InvalidSubpath)
    ));
    symlink(outside.path(), vault_dir.join("linked-dir")).unwrap();
    assert!(matches!(
        age_inbox::paths::resolve_existing_file(&vault_dir, "linked-dir/secret.age"),
        Err(InboxError::InvalidSubpath)
    ));
    // Even symlinks whose target stays inside the vault are rejected.
    std::fs::write(vault_dir.join("real.age"), b"inside").unwrap();
    symlink(
        vault_dir.join("real.age"),
        vault_dir.join("internal-link.age"),
    )
    .unwrap();
    assert!(matches!(
        resolve_payload(&vault_dir, "internal-link.age"),
        Err(InboxError::InvalidSubpath)
    ));
    assert_eq!(
        std::fs::read(outside.path().join("secret.age")).unwrap(),
        b"outside payload"
    );
    assert!(list_payloads(&vault_dir).unwrap() == vec!["real.age".to_string()]);
}

#[test]
fn hidden_subpath_segments_are_rejected_because_listings_skip_dotfiles() {
    for invalid in [".hidden", "docs/.hidden", "a/./b", ".env/file"] {
        assert!(!is_valid_subpath(invalid), "{invalid}");
    }
    assert!(is_valid_subpath("docs/visible"));
}
