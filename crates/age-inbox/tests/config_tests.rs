#![cfg(feature = "storage-json")]
use age_inbox::config::{parse_vault_config, read_vault_config_file, VaultMode, VaultPermissions};
use age_inbox::crypto::derive_keys;
use age_inbox::error::InboxError;
use age_inbox::vault::create_vault;

fn key() -> String {
    derive_keys("p", "v").unwrap().recipient.to_string()
}

fn permissions_line() -> String {
    serde_json::to_string(&VaultPermissions::default()).unwrap()
}

#[test]
fn modern_and_historical_complete_configs_are_accepted() {
    let key = key();
    let current = format!(
        "inbox-name: demo\npublic-key: {key}\npermissions: {}\n",
        permissions_line()
    );
    let config = parse_vault_config(&current).unwrap();
    assert_eq!(config.public_key, key);
    assert_eq!(config.permissions, VaultPermissions::default());
    assert_eq!(config.mode, VaultMode::Server);

    let historical_complete = format!(
        "inbox-name: demo\npublic-key: {key}\nallow-subfolders: false\npermissions: {}\n",
        permissions_line()
    );
    assert_eq!(
        parse_vault_config(&historical_complete)
            .unwrap()
            .permissions,
        VaultPermissions::default()
    );

    let conflicting = format!(
        "inbox-name: demo\npublic-key: {key}\nallow-subfolders: true\npermissions: {}\n",
        permissions_line()
    );
    assert!(matches!(
        parse_vault_config(&conflicting),
        Err(InboxError::InvalidConfig(_))
    ));
}

#[test]
fn vault_mode_is_optional_and_strict() {
    let key = key();
    let permissions = permissions_line();
    for (mode, expected) in [("server", VaultMode::Server), ("client", VaultMode::Client)] {
        let content = format!("mode: {mode}\npublic-key: {key}\npermissions: {permissions}\n");
        assert_eq!(parse_vault_config(&content).unwrap().mode, expected);
    }
    for invalid in [
        format!("mode: invalid\npublic-key: {key}\npermissions: {permissions}\n"),
        format!("mode: Client\npublic-key: {key}\npermissions: {permissions}\n"),
        format!("mode: client\nmode: server\npublic-key: {key}\npermissions: {permissions}\n"),
    ] {
        assert!(
            matches!(
                parse_vault_config(&invalid),
                Err(InboxError::InvalidConfig(_))
            ),
            "accepted: {invalid}"
        );
    }
}

#[test]
fn incomplete_permissions_never_fall_back_to_permissive_defaults() {
    let key = key();
    let no_permissions = format!("inbox-name: old\npublic-key: {key}\n");
    assert!(matches!(
        parse_vault_config(&no_permissions),
        Err(InboxError::MissingPermissions)
    ));

    let only_legacy_flag = format!("inbox-name: old\npublic-key: {key}\nallow-subfolders: true\n");
    assert!(matches!(
        parse_vault_config(&only_legacy_flag),
        Err(InboxError::MissingPermissions)
    ));

    let partial =
        format!("inbox-name: old\npublic-key: {key}\npermissions: {{\"allow_upload\":true}}\n");
    assert!(matches!(
        parse_vault_config(&partial),
        Err(InboxError::InvalidConfig(_))
    ));

    let malformed = format!("inbox-name: old\npublic-key: {key}\npermissions: not-json\n");
    assert!(matches!(
        parse_vault_config(&malformed),
        Err(InboxError::InvalidConfig(_))
    ));

    let unknown_flag = format!(
        "inbox-name: old\npublic-key: {key}\npermissions: {{\"allow_upload\":true,\"bogus\":false}}\n"
    );
    assert!(matches!(
        parse_vault_config(&unknown_flag),
        Err(InboxError::InvalidConfig(_))
    ));
}

#[test]
fn malformed_config_is_rejected_without_rewriting_anything() {
    let key = key();
    let cases = [
        format!(
            "public-key: {key}\nunknown: value\npermissions: {}\n",
            permissions_line()
        ),
        format!(
            "public-key: age1invalid\npermissions: {}\n",
            permissions_line()
        ),
        format!(
            "public-key: {key}\npublic-key: {key}\npermissions: {}\n",
            permissions_line()
        ),
        format!("inbox-name: a\npublic-key: {key}\n"),
        "no colon here\n".to_string(),
    ];
    for content in cases {
        assert!(parse_vault_config(&content).is_err(), "accepted: {content}");
    }
    let dir = tempfile::tempdir().unwrap();
    assert!(matches!(
        read_vault_config_file(dir.path()),
        Err(InboxError::VaultConfigMissing)
    ));
}

#[test]
fn create_vault_rejects_unsafe_or_reserved_names() {
    let dir = tempfile::tempdir().unwrap();
    for name in [
        "",
        ".",
        "..",
        "../escape",
        "a/b",
        "a\\b",
        "CON",
        "nul",
        "trailing.",
        "a:b",
        "quote\"",
    ] {
        assert!(
            matches!(
                create_vault(dir.path(), name, "pw", VaultPermissions::default()),
                Err(InboxError::InvalidName)
            ),
            "accepted invalid vault name {name:?}"
        );
    }
}
