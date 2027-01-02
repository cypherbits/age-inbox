#![allow(deprecated)]

mod common;

use age_inbox::content::encrypt_reader_to_writer;
use age_inbox::metadata::{decrypt_metadata_from_reader, encrypt_metadata_to_writer, FileMetadata};
use axum::http::StatusCode;
use reqwest::multipart::{Form, Part};
use serde_json::{json, Value};
use std::io::{Cursor, Read, Write};
use std::path::Path;

const VAULT: &str = "client-vault";

async fn create_client_vault(
    client: &reqwest::Client,
    base_url: &str,
    name: &str,
    public_key: &str,
    permissions: Value,
) {
    let response = client
        .post(format!("{base_url}/v2/inbox"))
        .json(&json!({
            "name": name,
            "mode": "client",
            "public_key": public_key,
            "permissions": permissions
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["success"], true);
    assert_eq!(body["public_key"], public_key);
}

fn encrypt_pair(
    recipient: &age::x25519::Recipient,
    payload: &[u8],
    filename: &str,
) -> (Vec<u8>, Vec<u8>, FileMetadata) {
    let metadata = FileMetadata {
        filename: Some(filename.to_string()),
        origin: Some("local-client".to_string()),
        filesize: Some(payload.len() as u64),
        extended: Default::default(),
    };
    let mut encrypted_payload = Vec::new();
    let mut payload_reader = payload;
    encrypt_reader_to_writer(recipient, &mut payload_reader, &mut encrypted_payload).unwrap();
    let mut encrypted_metadata = Vec::new();
    encrypt_metadata_to_writer(recipient, &metadata, &mut encrypted_metadata).unwrap();
    (encrypted_payload, encrypted_metadata, metadata)
}

fn encrypted_form(payload: Vec<u8>, metadata: Vec<u8>) -> Form {
    Form::new()
        .part("file", Part::bytes(payload).file_name("payload.age"))
        .part(
            "metadata",
            Part::bytes(metadata).file_name("metadata.meta.age"),
        )
}

async fn error_code(response: reqwest::Response) -> (StatusCode, String) {
    let status = response.status();
    let body: Value = response.json().await.unwrap_or_else(|_| json!({}));
    let code = body["error"]["code"].as_str().unwrap_or("").to_string();
    (status, code)
}

async fn upload_encrypted(
    client: &reqwest::Client,
    base_url: &str,
    vault: &str,
    path: Option<&str>,
    form: Form,
) -> reqwest::Response {
    let mut request = client.post(format!("{base_url}/v2/inbox/{vault}/upload-encrypted"));
    if let Some(path) = path {
        request = request.query(&[("path", path)]);
    }
    request.multipart(form).send().await.unwrap()
}

fn vault_entries(root: &Path, vault: &str) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(root.join(vault))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    names.sort();
    names
}

#[tokio::test]
async fn v2_client_mode_uploads_and_reads_encrypted_deposits_without_unlock() {
    let (base_url, dir) = common::setup_app().await;
    let client = reqwest::Client::new();
    let identity = age::x25519::Identity::generate();
    let recipient = identity.to_public();
    let public_key = recipient.to_string();
    create_client_vault(
        &client,
        &base_url,
        VAULT,
        &public_key,
        json!({"allow_subfolders": true}),
    )
    .await;

    let config: Value = client
        .get(format!("{base_url}/v2/inbox/{VAULT}/config"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(config["mode"], "client");
    assert_eq!(config["public_key"], public_key);
    assert_eq!(config["permissions"]["allow_subfolders"], true);
    let legacy_config: Value = client
        .get(format!("{base_url}/inbox/{VAULT}/config"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(legacy_config.get("mode").is_none());
    let raw_config =
        std::fs::read_to_string(dir.path().join(VAULT).join(".inbox-age.config")).unwrap();
    assert!(raw_config.contains("mode: client"));

    let payload: Vec<u8> = (0..150_000u32).map(|i| (i % 251) as u8).collect();
    let (encrypted_payload, encrypted_metadata, metadata) =
        encrypt_pair(&recipient, &payload, "report.bin");
    let upload = upload_encrypted(
        &client,
        &base_url,
        VAULT,
        Some("inbox"),
        encrypted_form(encrypted_payload.clone(), encrypted_metadata.clone()),
    )
    .await;
    assert_eq!(upload.status(), StatusCode::OK);
    let uploaded: Value = upload.json().await.unwrap();
    let stored_path = uploaded["path"].as_str().unwrap().to_string();
    assert!(stored_path.starts_with("inbox/drop-"));
    assert!(stored_path.ends_with(".age"));
    assert_eq!(uploaded["ciphertext_size"], encrypted_payload.len());
    assert!(uploaded.get("plaintext_size").is_none());

    let payload_path = dir.path().join(VAULT).join(&stored_path);
    let sidecar_path = age_inbox::paths::metadata_sidecar_for(&payload_path).unwrap();
    assert_eq!(std::fs::read(&payload_path).unwrap(), encrypted_payload);
    assert_eq!(std::fs::read(&sidecar_path).unwrap(), encrypted_metadata);

    let raw_list: Value = client
        .get(format!("{base_url}/v2/inbox/{VAULT}/raw/list"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(raw_list.as_array().unwrap().len(), 1);
    assert_eq!(raw_list[0]["path"], stored_path);
    let legacy_raw_list: Value = client
        .get(format!("{base_url}/inbox/{VAULT}/raw/list"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(legacy_raw_list.as_array().unwrap().len(), 1);

    let raw_payload = client
        .get(format!("{base_url}/v2/inbox/{VAULT}/raw/download"))
        .query(&[("path", stored_path.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(raw_payload.status(), StatusCode::OK);
    assert_eq!(
        raw_payload.bytes().await.unwrap().as_ref(),
        encrypted_payload.as_slice()
    );
    let raw_metadata = client
        .get(format!("{base_url}/v2/inbox/{VAULT}/raw/metadata"))
        .query(&[("path", stored_path.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(raw_metadata.status(), StatusCode::OK);
    assert_eq!(
        raw_metadata.bytes().await.unwrap().as_ref(),
        encrypted_metadata.as_slice()
    );

    let decryptor = age::Decryptor::new_buffered(encrypted_payload.as_slice()).unwrap();
    let mut reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .unwrap();
    let mut decoded = Vec::new();
    reader.read_to_end(&mut decoded).unwrap();
    assert_eq!(decoded, payload);
    assert_eq!(
        decrypt_metadata_from_reader(&identity, Cursor::new(encrypted_metadata)).unwrap(),
        metadata
    );

    for path in [
        format!("{base_url}/v2/inbox/{VAULT}/unlock"),
        format!("{base_url}/inbox/{VAULT}/unlock"),
    ] {
        let response = client
            .post(path)
            .json(&json!({"password": "anything"}))
            .send()
            .await
            .unwrap();
        let (status, code) = error_code(response).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        if code.is_empty() {
            // Legacy v1 envelope has a message, not a code.
        } else {
            assert_eq!(code, "vault_mode_not_allowed");
        }
    }
    for path in [
        format!("{base_url}/v2/inbox/{VAULT}/lock"),
        format!("{base_url}/inbox/{VAULT}/lock"),
    ] {
        let response = client.post(path).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    for endpoint in ["list", "metadata", "download", "delete"] {
        let method = if endpoint == "delete" {
            reqwest::Method::DELETE
        } else {
            reqwest::Method::GET
        };
        for version in ["v2/inbox", "inbox"] {
            let response = if version == "v2/inbox" {
                client
                    .request(
                        method.clone(),
                        format!("{base_url}/{version}/{VAULT}/{endpoint}"),
                    )
                    .query(&[("path", stored_path.as_str())])
                    .send()
                    .await
                    .unwrap()
            } else if endpoint == "list" {
                client
                    .get(format!("{base_url}/inbox/{VAULT}/list"))
                    .send()
                    .await
                    .unwrap()
            } else {
                client
                    .request(
                        method.clone(),
                        format!("{base_url}/{version}/{VAULT}/{endpoint}/{stored_path}"),
                    )
                    .send()
                    .await
                    .unwrap()
            };
            assert_eq!(
                response.status(),
                StatusCode::FORBIDDEN,
                "{version}/{endpoint}"
            );
        }
    }

    let plain_form = || {
        Form::new().part(
            "file",
            Part::bytes(b"plaintext upload".to_vec()).file_name("plain.txt"),
        )
    };
    let v2_plain = client
        .post(format!("{base_url}/v2/inbox/{VAULT}/upload"))
        .multipart(plain_form())
        .send()
        .await
        .unwrap();
    let (status, code) = error_code(v2_plain).await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::FORBIDDEN, "vault_mode_not_allowed")
    );
    for path in [
        format!("{base_url}/inbox/{VAULT}/upload"),
        format!("{base_url}/inbox/{VAULT}/upload/sub"),
    ] {
        let response = client
            .post(path)
            .multipart(plain_form())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    assert_eq!(
        vault_entries(dir.path(), VAULT),
        vec![".inbox-age.config".to_string(), "inbox".to_string()]
    );
    assert_eq!(
        std::fs::read_dir(dir.path().join(VAULT).join("inbox"))
            .unwrap()
            .count(),
        2
    );

    let deleted = client
        .delete(format!("{base_url}/v2/inbox/{VAULT}/raw/delete"))
        .query(&[("path", stored_path.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(deleted.status(), StatusCode::OK);
    assert!(!payload_path.exists());
    assert!(!sidecar_path.exists());
}

#[tokio::test]
async fn v2_creation_validates_mode_fields_and_encrypted_upload_is_client_only() {
    let (base_url, _dir) = common::setup_app().await;
    let client = reqwest::Client::new();
    let identity = age::x25519::Identity::generate();
    let public_key = identity.to_public().to_string();

    let server = client
        .post(format!("{base_url}/v2/inbox"))
        .json(&json!({"name": "server-default", "password": "pw"}))
        .send()
        .await
        .unwrap();
    assert_eq!(server.status(), StatusCode::OK);

    let server_config: Value = client
        .get(format!("{base_url}/v2/inbox/server-default/config"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(server_config["mode"] == "server");
    assert!(server_config["public_key"]
        .as_str()
        .unwrap()
        .starts_with("age1"));

    let encrypted = upload_encrypted(
        &client,
        &base_url,
        "server-default",
        None,
        encrypted_form(b"payload".to_vec(), b"metadata".to_vec()),
    )
    .await;
    let (status, code) = error_code(encrypted).await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::FORBIDDEN, "vault_mode_not_allowed")
    );

    let cases = [
        (
            json!({"name": "a", "mode": "server", "password": "pw", "public_key": public_key}),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            json!({"name": "b", "mode": "server"}),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            json!({"name": "c", "mode": "client", "password": "pw", "public_key": public_key}),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            json!({"name": "d", "mode": "client"}),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            json!({"name": "e", "mode": "client", "public_key": "age1invalid"}),
            StatusCode::BAD_REQUEST,
            "invalid_public_key",
        ),
        (
            json!({"name": "f", "mode": "other", "password": "pw"}),
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_request",
        ),
    ];
    for (body, expected_status, expected_code) in cases {
        let response = client
            .post(format!("{base_url}/v2/inbox"))
            .json(&body)
            .send()
            .await
            .unwrap();
        let (status, code) = error_code(response).await;
        assert_eq!(
            (status, code.as_str()),
            (expected_status, expected_code),
            "{body}"
        );
    }

    let explicit = client
        .post(format!("{base_url}/v2/inbox"))
        .json(&json!({"name": "server-explicit", "mode": "server", "password": "pw"}))
        .send()
        .await
        .unwrap();
    assert_eq!(explicit.status(), StatusCode::OK);
}

#[tokio::test]
async fn v2_encrypted_upload_validates_parts_headers_limits_and_cleans_up() {
    let (base_url, dir) = common::setup_app().await;
    let client = reqwest::Client::new();
    let identity = age::x25519::Identity::generate();
    let recipient = identity.to_public();
    let public_key = recipient.to_string();
    create_client_vault(
        &client,
        &base_url,
        VAULT,
        &public_key,
        json!({"allow_subfolders": true}),
    )
    .await;
    let (encrypted_payload, encrypted_metadata, _) =
        encrypt_pair(&recipient, b"encrypted payload", "doc.txt");

    let invalid_payload = upload_encrypted(
        &client,
        &base_url,
        VAULT,
        None,
        encrypted_form(b"not age".to_vec(), encrypted_metadata.clone()),
    )
    .await;
    assert_eq!(
        error_code(invalid_payload).await,
        (
            StatusCode::BAD_REQUEST,
            "invalid_encrypted_file".to_string()
        )
    );

    let invalid_metadata = upload_encrypted(
        &client,
        &base_url,
        VAULT,
        None,
        encrypted_form(encrypted_payload.clone(), b"not age".to_vec()),
    )
    .await;
    assert_eq!(
        error_code(invalid_metadata).await,
        (
            StatusCode::BAD_REQUEST,
            "invalid_encrypted_file".to_string()
        )
    );

    let mut scrypt_payload = Vec::new();
    {
        let encryptor = age::Encryptor::with_user_passphrase(age::secrecy::SecretString::from(
            "passphrase".to_string(),
        ));
        let mut writer = encryptor.wrap_output(&mut scrypt_payload).unwrap();
        writer.write_all(b"scrypt payload").unwrap();
        writer.finish().unwrap();
    }
    let scrypt = upload_encrypted(
        &client,
        &base_url,
        VAULT,
        None,
        encrypted_form(scrypt_payload, encrypted_metadata.clone()),
    )
    .await;
    assert_eq!(
        error_code(scrypt).await,
        (
            StatusCode::BAD_REQUEST,
            "invalid_encrypted_file".to_string()
        )
    );

    let missing_metadata = upload_encrypted(
        &client,
        &base_url,
        VAULT,
        None,
        Form::new().part(
            "file",
            Part::bytes(encrypted_payload.clone()).file_name("payload.age"),
        ),
    )
    .await;
    assert_eq!(
        error_code(missing_metadata).await,
        (StatusCode::BAD_REQUEST, "missing_metadata".to_string())
    );

    let duplicate_metadata = upload_encrypted(
        &client,
        &base_url,
        VAULT,
        None,
        Form::new()
            .part(
                "file",
                Part::bytes(encrypted_payload.clone()).file_name("payload.age"),
            )
            .part(
                "metadata",
                Part::bytes(encrypted_metadata.clone()).file_name("metadata.age"),
            )
            .part(
                "metadata",
                Part::bytes(encrypted_metadata.clone()).file_name("metadata.age"),
            ),
    )
    .await;
    assert_eq!(
        error_code(duplicate_metadata).await,
        (StatusCode::BAD_REQUEST, "invalid_multipart".to_string())
    );

    let unexpected_field = upload_encrypted(
        &client,
        &base_url,
        VAULT,
        None,
        Form::new()
            .part(
                "file",
                Part::bytes(encrypted_payload.clone()).file_name("payload.age"),
            )
            .text("filename", "plain.txt"),
    )
    .await;
    assert_eq!(
        error_code(unexpected_field).await,
        (StatusCode::BAD_REQUEST, "invalid_multipart".to_string())
    );

    let missing_file = upload_encrypted(
        &client,
        &base_url,
        VAULT,
        None,
        Form::new().part(
            "metadata",
            Part::bytes(encrypted_metadata.clone()).file_name("metadata.age"),
        ),
    )
    .await;
    assert_eq!(
        error_code(missing_file).await,
        (StatusCode::BAD_REQUEST, "missing_file".to_string())
    );

    let oversized_metadata = upload_encrypted(
        &client,
        &base_url,
        VAULT,
        None,
        encrypted_form(
            encrypted_payload.clone(),
            vec![0u8; age_inbox::content::MAX_METADATA_BYTES + 64 * 1024 + 1],
        ),
    )
    .await;
    assert_eq!(
        error_code(oversized_metadata).await,
        (
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large".to_string()
        )
    );

    assert_eq!(
        vault_entries(dir.path(), VAULT),
        vec![".inbox-age.config".to_string()]
    );

    // Metadata may precede the payload part in the multipart body.
    let success = upload_encrypted(
        &client,
        &base_url,
        VAULT,
        Some("incoming"),
        Form::new()
            .part(
                "metadata",
                Part::bytes(encrypted_metadata).file_name("metadata.age"),
            )
            .part(
                "file",
                Part::bytes(encrypted_payload).file_name("payload.age"),
            ),
    )
    .await;
    assert_eq!(success.status(), StatusCode::OK);
    let uploaded: Value = success.json().await.unwrap();
    assert!(uploaded["path"]
        .as_str()
        .unwrap()
        .starts_with("incoming/drop-"));
}
