use age_inbox::crypto::{
    derive_keys, vault_name_salt, ARGON2_ITERATIONS, ARGON2_MEMORY_KIB, ARGON2_PARALLELISM,
};

#[test]
fn historical_key_derivation_vectors_are_unchanged() {
    // Recipients produced by age-inbox at commit 5239139 (age 0.11.3,
    // Argon2 defaults). Updating dependencies must never change these.
    let vectors = [
        (
            "compatibility-password",
            "compatibility-vault",
            "age1yk3mk4x4sv5pp3ahd3ts78qayudvq9luz9cypvsdsxcdp29am57s49q3w5",
        ),
        (
            "correct horse battery staple",
            "vault",
            "age12lxskk98qgzhp7ekh8c286sv2jtvf98cxqgr79m2z97uytvy8d7qv0fcj2",
        ),
        (
            "mypassword",
            "testvault",
            "age14lkc6ssf3exm7dqq53s7k5z2egdyhl7ygtkgmyuxnnx02taelc0s76mt0k",
        ),
        (
            "contraseña-ñ",
            "bóveda",
            "age1g2errqag52tu70lsrksvwhh4v74uqlztc009rkvsl4whtganjayqd5zker",
        ),
    ];
    for (password, name, expected_recipient) in vectors {
        let keys = derive_keys(password, name).expect("derivation succeeds");
        assert_eq!(keys.recipient.to_string(), expected_recipient);
        assert_eq!(keys.identity.to_public().to_string(), expected_recipient);
    }
    assert_eq!(
        (ARGON2_MEMORY_KIB, ARGON2_ITERATIONS, ARGON2_PARALLELISM),
        (19 * 1024, 2, 1)
    );
}

#[test]
fn derivation_is_deterministic_and_context_bound() {
    let baseline = derive_keys("password", "vault").unwrap();
    assert_eq!(
        derive_keys("password", "vault")
            .unwrap()
            .recipient
            .to_string(),
        baseline.recipient.to_string()
    );
    assert_ne!(
        derive_keys("other-password", "vault")
            .unwrap()
            .recipient
            .to_string(),
        baseline.recipient.to_string()
    );
    assert_ne!(
        derive_keys("password", "other-vault")
            .unwrap()
            .recipient
            .to_string(),
        baseline.recipient.to_string()
    );
    assert!(baseline.recipient.to_string().starts_with("age1"));
}

#[test]
fn only_first_sixteen_name_bytes_affect_salt() {
    assert_eq!(
        vault_name_salt("0123456789abcdef-one"),
        vault_name_salt("0123456789abcdef-two")
    );
    assert_eq!(
        derive_keys("password", "0123456789abcdef-one")
            .unwrap()
            .recipient
            .to_string(),
        derive_keys("password", "0123456789abcdef-two")
            .unwrap()
            .recipient
            .to_string()
    );
    let short = vault_name_salt("a");
    assert_eq!(&short[..1], b"a");
    assert_eq!(
        &short[1..],
        &[
            0xAB, 0xA8, 0xA9, 0xAE, 0xAF, 0xAC, 0xAD, 0xA2, 0xA3, 0xA0, 0xA1, 0xA6, 0xA7, 0xA4,
            0xA5
        ]
    );
}
