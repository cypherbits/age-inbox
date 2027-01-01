mod common;

use age_inbox_server::api::{spawn_expiry_reaper, AppState};
use axum::http::StatusCode;
use reqwest::multipart::{Form, Part};
use serde_json::{json, Value};
use std::path::Path;
use std::time::Duration;

async fn create_vault(
    client: &reqwest::Client,
    base_url: &str,
    name: &str,
    password: &str,
    permissions: Value,
) {
    let response = client
        .post(format!("{base_url}/v2/inbox"))
        .json(&json!({"name": name, "password": password, "permissions": permissions}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

async fn unlock(client: &reqwest::Client, base_url: &str, name: &str, password: &str) {
    let response = client
        .post(format!("{base_url}/v2/inbox/{name}/unlock"))
        .json(&json!({"password": password}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

async fn upload(
    client: &reqwest::Client,
    base_url: &str,
    name: &str,
    filename: &str,
    origin: &str,
    payload: Vec<u8>,
) -> String {
    let form = Form::new()
        .text("filename", filename.to_string())
        .text("origin", origin.to_string())
        .part("file", Part::bytes(payload).file_name(filename.to_string()));
    let response = client
        .post(format!("{base_url}/v2/inbox/{name}/upload"))
        .multipart(form)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = response.json().await.unwrap();
    body["path"].as_str().unwrap().to_string()
}

async fn download(
    client: &reqwest::Client,
    base_url: &str,
    name: &str,
    path: &str,
    range: Option<&str>,
) -> reqwest::Response {
    let mut request = client
        .get(format!("{base_url}/v2/inbox/{name}/download"))
        .query(&[("path", path)]);
    if let Some(range) = range {
        request = request.header("Range", range);
    }
    request.send().await.unwrap()
}

async fn download_raw(
    client: &reqwest::Client,
    base_url: &str,
    name: &str,
    path: &str,
    range: Option<&str>,
) -> reqwest::Response {
    let mut request = client
        .get(format!("{base_url}/v2/inbox/{name}/raw/download"))
        .query(&[("path", path)]);
    if let Some(range) = range {
        request = request.header("Range", range);
    }
    request.send().await.unwrap()
}

#[tokio::test]
async fn v2_decrypted_and_raw_range_semantics_follow_rfc_9110() {
    let (base_url, _dir) = common::setup_app().await;
    let client = reqwest::Client::new();
    create_vault(&client, &base_url, "range-vault", "pw", json!({})).await;
    let payload: Vec<u8> = (0..150_000u32).map(|i| ((i * 7 + 1) % 251) as u8).collect();
    let path = upload(
        &client,
        &base_url,
        "range-vault",
        "data.bin",
        "range-test",
        payload.clone(),
    )
    .await;
    unlock(&client, &base_url, "range-vault", "pw").await;

    let cases: [(&str, u64, u64); 5] = [
        ("bytes=0-9", 0, 9),
        ("bytes=131071-131072", 131_071, 131_072),
        ("bytes=149990-", 149_990, 149_999),
        ("bytes=-10", 149_990, 149_999),
        ("bytes=-999999", 0, 149_999),
    ];
    for (header, start, end) in cases {
        let response = download(&client, &base_url, "range-vault", &path, Some(header)).await;
        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT, "{header}");
        assert_eq!(
            response.headers()["content-range"],
            format!("bytes {start}-{end}/150000")
        );
        assert_eq!(
            response.headers()["content-length"],
            (end - start + 1).to_string()
        );
        assert_eq!(
            response.bytes().await.unwrap().as_ref(),
            &payload[start as usize..=end as usize],
            "{header}"
        );
    }

    for header in ["bytes=150000-", "bytes=10-9"] {
        let response = download(&client, &base_url, "range-vault", &path, Some(header)).await;
        assert_eq!(
            response.status(),
            StatusCode::RANGE_NOT_SATISFIABLE,
            "{header}"
        );
        assert_eq!(response.headers()["content-range"], "bytes */150000");
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["error"]["code"], "range_not_satisfiable");
    }

    for header in ["items=0-9", "bytes=0-1,5-6", "bytes=abc-def", "bytes=1-2-3"] {
        let response = download(&client, &base_url, "range-vault", &path, Some(header)).await;
        assert_eq!(response.status(), StatusCode::OK, "{header}");
        assert_eq!(response.bytes().await.unwrap().as_ref(), payload.as_slice());
    }

    let if_range = client
        .get(format!("{base_url}/v2/inbox/range-vault/download"))
        .query(&[("path", &path)])
        .header("Range", "bytes=0-9")
        .header("If-Range", "\"some-validator\"")
        .send()
        .await
        .unwrap();
    assert_eq!(if_range.status(), StatusCode::OK);
    assert_eq!(if_range.bytes().await.unwrap().as_ref(), payload.as_slice());

    let raw_full = download_raw(&client, &base_url, "range-vault", &path, None).await;
    assert_eq!(raw_full.status(), StatusCode::OK);
    let raw_bytes = raw_full.bytes().await.unwrap();
    let raw_total = raw_bytes.len() as u64;
    let raw_ranges: [(String, usize, usize); 4] = [
        ("bytes=0-9".to_string(), 0, 9),
        ("bytes=10-".to_string(), 10, raw_bytes.len() - 1),
        (
            "bytes=-20".to_string(),
            raw_bytes.len() - 20,
            raw_bytes.len() - 1,
        ),
        ("bytes=-999999".to_string(), 0, raw_bytes.len() - 1),
    ];
    for (header, start, end) in raw_ranges {
        let response = download_raw(&client, &base_url, "range-vault", &path, Some(&header)).await;
        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            response.headers()["content-range"],
            format!("bytes {start}-{end}/{raw_total}")
        );
        assert_eq!(
            response.bytes().await.unwrap().as_ref(),
            &raw_bytes[start..=end],
            "{header}"
        );
    }
    let raw_416 = download_raw(
        &client,
        &base_url,
        "range-vault",
        &path,
        Some("bytes=999999-"),
    )
    .await;
    assert_eq!(raw_416.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(
        raw_416.headers()["content-range"],
        format!("bytes */{raw_total}")
    );
    let body: Value = raw_416.json().await.unwrap();
    assert_eq!(body["error"]["code"], "range_not_satisfiable");
}

#[tokio::test]
async fn v2_empty_plaintext_ignores_range_and_returns_empty_200() {
    let (base_url, _dir) = common::setup_app().await;
    let client = reqwest::Client::new();
    create_vault(&client, &base_url, "empty-vault", "pw", json!({})).await;
    let path = upload(
        &client,
        &base_url,
        "empty-vault",
        "empty.txt",
        "test",
        Vec::new(),
    )
    .await;
    unlock(&client, &base_url, "empty-vault", "pw").await;
    for header in ["bytes=0-9", "bytes=-10", "bytes=0-"] {
        let response = download(&client, &base_url, "empty-vault", &path, Some(header)).await;
        assert_eq!(response.status(), StatusCode::OK, "{header}");
        assert!(response.bytes().await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn v2_range_total_comes_from_payload_and_legacy_sidecar_without_size_works() {
    let dir = tempfile::tempdir().unwrap();
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../age-inbox/tests/fixtures/legacy-vault");
    let legacy_dir = dir.path().join("legacy-vault");
    std::fs::create_dir_all(&legacy_dir).unwrap();
    for entry in std::fs::read_dir(&fixture).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), legacy_dir.join(entry.file_name())).unwrap();
    }
    let state = AppState::new(dir.path().to_path_buf());
    let (base_url, dir) = common::serve_app(state, dir).await;
    let client = reqwest::Client::new();
    unlock(&client, &base_url, "legacy-vault", "compatibility-password").await;

    let list: Value = client
        .get(format!("{base_url}/v2/inbox/legacy-vault/list"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let no_size = list
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["path"] == "drop-nosize.age")
        .unwrap();
    assert_eq!(no_size["filename"], "no-size.txt");
    assert_eq!(no_size["origin"], Value::Null);

    let response = download(
        &client,
        &base_url,
        "legacy-vault",
        "drop-nosize.age",
        Some("bytes=0-3"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(response.headers()["content-range"], "bytes 0-3/29");
    assert_eq!(response.bytes().await.unwrap().as_ref(), b"side");

    let metadata: Value = client
        .get(format!("{base_url}/v2/inbox/legacy-vault/metadata"))
        .query(&[("path", "drop-legacy0000000000000000000000001.age")])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(metadata["plaintext_size"], 70_000);
    assert_eq!(metadata["extended"]["tag"], "from-0.11");

    let legacy_range = download(
        &client,
        &base_url,
        "legacy-vault",
        "drop-legacy0000000000000000000000001.age",
        Some("bytes=69990-69999"),
    )
    .await;
    assert_eq!(legacy_range.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        legacy_range.headers()["content-range"],
        "bytes 69990-69999/70000"
    );
    assert_eq!(legacy_range.bytes().await.unwrap().len(), 10);

    // A sidecar with a deliberately wrong filesize must not affect Range.
    create_vault(
        &client,
        &base_url,
        "wrong-size",
        "wrong-password",
        json!({}),
    )
    .await;
    let payload: Vec<u8> = (0..100u8).collect();
    let path = upload(
        &client,
        &base_url,
        "wrong-size",
        "x.bin",
        "test",
        payload.clone(),
    )
    .await;
    unlock(&client, &base_url, "wrong-size", "wrong-password").await;
    let keys = age_inbox::crypto::derive_keys("wrong-password", "wrong-size").unwrap();
    let wrong_metadata = age_inbox::metadata::FileMetadata {
        filename: Some("x.bin".into()),
        origin: None,
        filesize: Some(1),
        ..Default::default()
    };
    let payload_file = dir.path().join("wrong-size").join(&path);
    let sidecar = age_inbox::paths::metadata_sidecar_for(&payload_file).unwrap();
    let temp_sidecar = dir.path().join("replacement.meta.age");
    age_inbox::metadata::encrypt_metadata_file(&keys.recipient, &wrong_metadata, &temp_sidecar)
        .unwrap();
    std::fs::rename(&temp_sidecar, &sidecar).unwrap();
    let response = download(&client, &base_url, "wrong-size", &path, Some("bytes=90-99")).await;
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(response.headers()["content-range"], "bytes 90-99/100");
    assert_eq!(response.bytes().await.unwrap().as_ref(), &payload[90..=99]);
}

#[tokio::test]
async fn v2_metadata_permission_hides_original_metadata_from_other_endpoints() {
    let (base_url, _dir) = common::setup_app().await;
    let client = reqwest::Client::new();
    create_vault(
        &client,
        &base_url,
        "private-meta",
        "pw",
        json!({"allow_metadata": false}),
    )
    .await;
    let path = upload(
        &client,
        &base_url,
        "private-meta",
        "confidential-report-name.pdf",
        "confidential-origin",
        b"document bytes".to_vec(),
    )
    .await;
    unlock(&client, &base_url, "private-meta", "pw").await;

    let metadata = client
        .get(format!("{base_url}/v2/inbox/private-meta/metadata"))
        .query(&[("path", &path)])
        .send()
        .await
        .unwrap();
    assert_eq!(metadata.status(), StatusCode::FORBIDDEN);
    let body: Value = metadata.json().await.unwrap();
    assert_eq!(body["error"]["code"], "permission_denied");

    let list: Value = client
        .get(format!("{base_url}/v2/inbox/private-meta/list"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list[0]["filename"], Value::Null);
    assert_eq!(list[0]["origin"], Value::Null);
    assert!(list[0]["ciphertext_size"].as_u64().unwrap() > 0);

    let download = download(&client, &base_url, "private-meta", &path, None).await;
    assert_eq!(download.status(), StatusCode::OK);
    let disposition = download.headers()["content-disposition"]
        .to_str()
        .unwrap()
        .to_string();
    assert!(!disposition.contains("confidential"));
    assert!(disposition.contains(path.trim_end_matches(".age")));
    assert_eq!(download.bytes().await.unwrap().as_ref(), b"document bytes");
}

#[tokio::test]
async fn v2_expired_unlock_is_rejected_for_delete_and_evicted_in_background() {
    let dir = tempfile::tempdir().unwrap();
    let state =
        AppState::new(dir.path().to_path_buf()).with_unlock_duration(Duration::from_millis(120));
    let (base_url, _dir) = common::serve_app(state.clone(), dir).await;
    let client = reqwest::Client::new();
    create_vault(&client, &base_url, "expiry-vault", "pw", json!({})).await;
    let path = upload(
        &client,
        &base_url,
        "expiry-vault",
        "x.txt",
        "test",
        b"expires".to_vec(),
    )
    .await;
    unlock(&client, &base_url, "expiry-vault", "pw").await;
    assert_eq!(state.unlocked_vaults.read().await.len(), 1);
    tokio::time::sleep(Duration::from_millis(180)).await;
    let delete = client
        .delete(format!("{base_url}/v2/inbox/expiry-vault/delete"))
        .query(&[("path", &path)])
        .send()
        .await
        .unwrap();
    assert_eq!(delete.status(), StatusCode::UNAUTHORIZED);
    let body: Value = delete.json().await.unwrap();
    assert_eq!(body["error"]["code"], "vault_unlock_expired");
    let raw: Value = client
        .get(format!("{base_url}/v2/inbox/expiry-vault/raw/list"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(raw.as_array().unwrap().len(), 1);

    unlock(&client, &base_url, "expiry-vault", "pw").await;
    let reaper = spawn_expiry_reaper(state.clone(), Duration::from_millis(15));
    tokio::time::sleep(Duration::from_millis(180)).await;
    assert!(state.unlocked_vaults.read().await.is_empty());
    reaper.abort();
}

#[tokio::test]
async fn v2_delete_targets_only_payloads_and_raw_delete_works_when_locked() {
    let (base_url, _dir) = common::setup_app().await;
    let client = reqwest::Client::new();
    create_vault(&client, &base_url, "delete-vault", "pw", json!({})).await;
    let path = upload(
        &client,
        &base_url,
        "delete-vault",
        "keep.txt",
        "test",
        b"keep".to_vec(),
    )
    .await;
    let sidecar = path.replace(".age", ".meta.age");
    unlock(&client, &base_url, "delete-vault", "pw").await;
    for invalid in [sidecar.as_str(), "missing.txt", "../delete-vault/keep.txt"] {
        let response = client
            .delete(format!("{base_url}/v2/inbox/delete-vault/delete"))
            .query(&[("path", invalid)])
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{invalid}");
    }
    let still_there: Value = client
        .get(format!("{base_url}/v2/inbox/delete-vault/raw/list"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(still_there.as_array().unwrap().len(), 1);

    let lock = client
        .post(format!("{base_url}/v2/inbox/delete-vault/lock"))
        .send()
        .await
        .unwrap();
    assert_eq!(lock.status(), StatusCode::OK);
    let owned_delete = client
        .delete(format!("{base_url}/v2/inbox/delete-vault/delete"))
        .query(&[("path", &path)])
        .send()
        .await
        .unwrap();
    assert_eq!(owned_delete.status(), StatusCode::UNAUTHORIZED);
    let raw_delete = client
        .delete(format!("{base_url}/v2/inbox/delete-vault/raw/delete"))
        .query(&[("path", &path)])
        .send()
        .await
        .unwrap();
    assert_eq!(raw_delete.status(), StatusCode::OK);
    let empty: Value = client
        .get(format!("{base_url}/v2/inbox/delete-vault/raw/list"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(empty, json!([]));
}

#[tokio::test]
async fn lock_waits_for_in_flight_unlock_and_leaves_vault_locked() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::new(dir.path().to_path_buf());
    let (base_url, _dir) = common::serve_app(state.clone(), dir).await;
    let client = reqwest::Client::new();
    create_vault(&client, &base_url, "race-vault", "pw", json!({})).await;

    // Hold the per-vault stripe so both requests queue in a known order.
    let stripe_guard = state.stripe("race-vault").lock().await;
    let unlock_client = client.clone();
    let unlock_url = base_url.clone();
    let unlock_task = tokio::spawn(async move {
        unlock_client
            .post(format!("{unlock_url}/v2/inbox/race-vault/unlock"))
            .json(&json!({"password": "pw"}))
            .send()
            .await
            .unwrap()
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    let lock_client = client.clone();
    let lock_url = base_url.clone();
    let lock_task = tokio::spawn(async move {
        lock_client
            .post(format!("{lock_url}/v2/inbox/race-vault/lock"))
            .send()
            .await
            .unwrap()
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    drop(stripe_guard);

    assert_eq!(unlock_task.await.unwrap().status(), StatusCode::OK);
    assert_eq!(lock_task.await.unwrap().status(), StatusCode::OK);
    assert!(state.unlocked_vaults.read().await.is_empty());
    let list = client
        .get(format!("{base_url}/v2/inbox/race-vault/list"))
        .send()
        .await
        .unwrap();
    assert_eq!(list.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn v2_missing_sidecar_is_reported_without_listing_or_serving_it() {
    let (base_url, dir) = common::setup_app().await;
    let client = reqwest::Client::new();
    create_vault(&client, &base_url, "orphan-vault", "pw", json!({})).await;
    let path = upload(
        &client,
        &base_url,
        "orphan-vault",
        "orphan.txt",
        "test",
        b"orphan payload".to_vec(),
    )
    .await;
    unlock(&client, &base_url, "orphan-vault", "pw").await;
    let sidecar = dir
        .path()
        .join("orphan-vault")
        .join(path.replace(".age", ".meta.age"));
    std::fs::remove_file(sidecar).unwrap();

    let list: Value = client
        .get(format!("{base_url}/v2/inbox/orphan-vault/list"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list, json!([]));
    let raw_list: Value = client
        .get(format!("{base_url}/v2/inbox/orphan-vault/raw/list"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(raw_list, json!([]));
    for response in [
        download(&client, &base_url, "orphan-vault", &path, None).await,
        download(&client, &base_url, "orphan-vault", &path, Some("bytes=0-3")).await,
    ] {
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["error"]["code"], "metadata_not_found");
    }
    let metadata = client
        .get(format!("{base_url}/v2/inbox/orphan-vault/metadata"))
        .query(&[("path", &path)])
        .send()
        .await
        .unwrap();
    assert_eq!(metadata.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        metadata.json::<Value>().await.unwrap()["error"]["code"],
        "metadata_not_found"
    );
    let raw = download_raw(&client, &base_url, "orphan-vault", &path, Some("bytes=0-9")).await;
    assert_eq!(raw.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(raw.bytes().await.unwrap().len(), 10);
}

#[tokio::test]
async fn legacy_delete_also_rejects_expired_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let state =
        AppState::new(dir.path().to_path_buf()).with_unlock_duration(Duration::from_millis(120));
    let (base_url, _dir) = common::serve_app(state, dir).await;
    let client = reqwest::Client::new();
    create_vault(&client, &base_url, "legacy-expiry", "pw", json!({})).await;
    let path = upload(
        &client,
        &base_url,
        "legacy-expiry",
        "x.txt",
        "test",
        b"expires".to_vec(),
    )
    .await;
    let unlock = client
        .post(format!("{base_url}/inbox/legacy-expiry/unlock"))
        .json(&json!({"password": "pw"}))
        .send()
        .await
        .unwrap();
    assert_eq!(unlock.status(), StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(180)).await;
    let delete = client
        .delete(format!("{base_url}/inbox/legacy-expiry/delete/{path}"))
        .send()
        .await
        .unwrap();
    assert_eq!(delete.status(), StatusCode::FORBIDDEN);
    let raw_list: Value = client
        .get(format!("{base_url}/inbox/legacy-expiry/raw/list"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(raw_list.as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn v2_lock_unlock_permission_and_wrong_password_are_structured_errors() {
    let (base_url, _dir) = common::setup_app().await;
    let client = reqwest::Client::new();
    create_vault(
        &client,
        &base_url,
        "disabled-lock",
        "pw",
        json!({"allow_lock_unlock": false}),
    )
    .await;
    let wrong = client
        .post(format!("{base_url}/v2/inbox/disabled-lock/unlock"))
        .json(&json!({"password": "wrong"}))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        wrong.json::<Value>().await.unwrap()["error"]["code"],
        "permission_denied"
    );

    create_vault(&client, &base_url, "normal-lock", "pw", json!({})).await;
    let wrong = client
        .post(format!("{base_url}/v2/inbox/normal-lock/unlock"))
        .json(&json!({"password": "wrong"}))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        wrong.json::<Value>().await.unwrap()["error"]["code"],
        "invalid_password"
    );
}
