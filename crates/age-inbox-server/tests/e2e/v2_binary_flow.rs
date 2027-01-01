use super::common::spawn_server_at;
use axum::http::StatusCode;
use reqwest::multipart::{Form, Part};
use serde_json::{json, Value};
use std::path::Path;

#[tokio::test]
async fn e2e_binary_v2_upload_ranges_and_restart_persistence() {
    let vaults_dir = tempfile::tempdir().unwrap();
    let mut server = spawn_server_at(vaults_dir.path()).await;
    let base_url = server.base_url.clone();
    let admin = reqwest::Client::new();
    let reader = reqwest::Client::new();

    let create = admin
        .post(format!("{base_url}/v2/inbox"))
        .json(&json!({
            "name": "binary-vault",
            "password": "binary-password",
            "permissions": {"allow_subfolders": true}
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create.status(), StatusCode::OK);

    let payload: Vec<u8> = (0..300_000u32)
        .map(|i| ((i * 23 + 5) % 251) as u8)
        .collect();
    let upload = admin
        .post(format!("{base_url}/v2/inbox/binary-vault/upload"))
        .query(&[("path", "nested")])
        .multipart(
            Form::new()
                .text("filename", "binary-data.bin")
                .text("origin", "e2e")
                .part(
                    "file",
                    Part::bytes(payload.clone()).file_name("binary-data.bin"),
                ),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(upload.status(), StatusCode::OK);
    let uploaded: Value = upload.json().await.unwrap();
    let path = uploaded["path"].as_str().unwrap().to_string();
    assert!(path.starts_with("nested/drop-"));
    assert_eq!(uploaded["plaintext_size"], payload.len());

    let unlock = admin
        .post(format!("{base_url}/v2/inbox/binary-vault/unlock"))
        .json(&json!({"password": "binary-password"}))
        .send()
        .await
        .unwrap();
    assert_eq!(unlock.status(), StatusCode::OK);

    // Another client uses the process-wide unlock window.
    let start = 299_000u64;
    let range = reader
        .get(format!("{base_url}/v2/inbox/binary-vault/download"))
        .query(&[("path", &path)])
        .header("Range", format!("bytes={start}-{end}", end = 299_999))
        .send()
        .await
        .unwrap();
    assert_eq!(range.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        range.headers()["content-range"],
        format!("bytes 299000-299999/{}", payload.len())
    );
    assert_eq!(
        range.bytes().await.unwrap().as_ref(),
        &payload[start as usize..300_000]
    );

    let metadata: Value = reader
        .get(format!("{base_url}/v2/inbox/binary-vault/metadata"))
        .query(&[("path", &path)])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(metadata["filename"], "binary-data.bin");
    assert_eq!(metadata["plaintext_size"], payload.len());

    server.shutdown().await;

    // Restart on the same directory: files and keys survive, unlock state does not.
    let mut restarted = spawn_server_at(vaults_dir.path()).await;
    let base_url = restarted.base_url.clone();
    let locked = admin
        .get(format!("{base_url}/v2/inbox/binary-vault/list"))
        .send()
        .await
        .unwrap();
    assert_eq!(locked.status(), StatusCode::UNAUTHORIZED);
    let unlock = admin
        .post(format!("{base_url}/v2/inbox/binary-vault/unlock"))
        .json(&json!({"password": "binary-password"}))
        .send()
        .await
        .unwrap();
    assert_eq!(unlock.status(), StatusCode::OK);

    let raw_list: Value = admin
        .get(format!("{base_url}/v2/inbox/binary-vault/raw/list"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(raw_list.as_array().unwrap().len(), 1);
    assert_eq!(raw_list[0]["path"], path);

    let full = reader
        .get(format!("{base_url}/v2/inbox/binary-vault/download"))
        .query(&[("path", &path)])
        .send()
        .await
        .unwrap();
    assert_eq!(full.status(), StatusCode::OK);
    assert_eq!(full.bytes().await.unwrap().as_ref(), payload.as_slice());

    let raw_download = reader
        .get(format!("{base_url}/v2/inbox/binary-vault/raw/download"))
        .query(&[("path", &path)])
        .header("Range", "bytes=0-15")
        .send()
        .await
        .unwrap();
    assert_eq!(raw_download.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(raw_download.bytes().await.unwrap().len(), 16);

    restarted.shutdown().await;
}

#[tokio::test]
async fn e2e_binary_serves_legacy_fixture_and_deletes_safely() {
    let vaults_dir = tempfile::tempdir().unwrap();
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../age-inbox/tests/fixtures/legacy-vault");
    let target = vaults_dir.path().join("legacy-vault");
    std::fs::create_dir_all(&target).unwrap();
    for entry in std::fs::read_dir(&fixture).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), target.join(entry.file_name())).unwrap();
    }
    let mut server = spawn_server_at(vaults_dir.path()).await;
    let base_url = server.base_url.clone();
    let client = reqwest::Client::new();
    let unlock = client
        .post(format!("{base_url}/v2/inbox/legacy-vault/unlock"))
        .json(&json!({"password": "compatibility-password"}))
        .send()
        .await
        .unwrap();
    assert_eq!(unlock.status(), StatusCode::OK);
    let suffix = client
        .get(format!("{base_url}/v2/inbox/legacy-vault/download"))
        .query(&[("path", "drop-nosize.age")])
        .header("Range", "bytes=-4")
        .send()
        .await
        .unwrap();
    assert_eq!(suffix.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(suffix.headers()["content-range"], "bytes 25-28/29");
    assert_eq!(suffix.bytes().await.unwrap().as_ref(), b"size");

    let invalid_sidecar_delete = client
        .delete(format!("{base_url}/v2/inbox/legacy-vault/raw/delete"))
        .query(&[("path", "drop-nosize.meta.age")])
        .send()
        .await
        .unwrap();
    assert_eq!(invalid_sidecar_delete.status(), StatusCode::BAD_REQUEST);
    let delete = client
        .delete(format!("{base_url}/v2/inbox/legacy-vault/delete"))
        .query(&[("path", "drop-nosize.age")])
        .send()
        .await
        .unwrap();
    assert_eq!(delete.status(), StatusCode::OK);
    assert!(!target.join("drop-nosize.age").exists());
    assert!(!target.join("drop-nosize.meta.age").exists());
    assert!(target
        .join("drop-legacy0000000000000000000000001.age")
        .exists());
    server.shutdown().await;
}
