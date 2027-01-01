mod common;

use axum::http::StatusCode;
use serde_json::{json, Value};
use std::path::Path;

async fn v2_create(
    client: &reqwest::Client,
    base_url: &str,
    name: &str,
    permissions: Value,
) -> Value {
    let response = client
        .post(format!("{base_url}/v2/inbox"))
        .json(&json!({
            "name": name,
            "password": "s3cret-password",
            "permissions": permissions
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.json().await.unwrap()
}

async fn v2_unlock(client: &reqwest::Client, base_url: &str, name: &str) {
    let response = client
        .post(format!("{base_url}/v2/inbox/{name}/unlock"))
        .json(&json!({"password": "s3cret-password"}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["expires_in_seconds"], 3600);
    assert!(body["message"].as_str().unwrap().contains("unlocked"));
}

async fn v2_upload(
    client: &reqwest::Client,
    base_url: &str,
    name: &str,
    query: &[(&str, &str)],
    form: reqwest::multipart::Form,
) -> reqwest::Response {
    client
        .post(format!("{base_url}/v2/inbox/{name}/upload"))
        .query(query)
        .multipart(form)
        .send()
        .await
        .unwrap()
}

async fn error_code(response: reqwest::Response) -> (StatusCode, String, String) {
    let status = response.status();
    let body: Value = response.json().await.unwrap();
    let code = body["error"]["code"].as_str().unwrap_or("").to_string();
    let message = body["error"]["message"].as_str().unwrap_or("").to_string();
    (status, code, message)
}

#[tokio::test]
async fn v2_full_owner_flow_is_shared_by_all_clients() {
    let (base_url, _dir) = common::setup_app().await;
    let admin = reqwest::Client::new();
    let other_client = reqwest::Client::new();

    let created = v2_create(
        &admin,
        &base_url,
        "v2-flow",
        json!({
            "allow_subfolders": true,
            "allow_upload": true,
            "allow_download": true,
            "allow_list": true,
            "allow_delete": true,
            "allow_metadata": true,
            "allow_lock_unlock": true
        }),
    )
    .await;
    assert_eq!(created["success"], true);
    assert!(created["public_key"].as_str().unwrap().starts_with("age1"));

    let config: Value = admin
        .get(format!("{base_url}/v2/inbox/v2-flow/config"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(config["permissions"]["allow_subfolders"], true);
    assert!(config["permissions"].get("public-key").is_none());

    let payload: Vec<u8> = (0..150_000u32)
        .map(|i| ((i * 11 + 3) % 251) as u8)
        .collect();
    let form = reqwest::multipart::Form::new()
        .text("filename", "reporte-ñ.txt")
        .text("origin", "browser")
        .text("extended", r#"{"tag":"one","count":2}"#)
        .text("custom", "extra-value")
        .part(
            "file",
            reqwest::multipart::Part::bytes(payload.clone()).file_name("ignored-file-name.bin"),
        );
    let upload = v2_upload(&admin, &base_url, "v2-flow", &[("path", "docs/2026")], form).await;
    assert_eq!(upload.status(), StatusCode::OK);
    let uploaded: Value = upload.json().await.unwrap();
    let file_path = uploaded["path"].as_str().unwrap().to_string();
    assert!(file_path.starts_with("docs/2026/drop-"));
    assert!(file_path.ends_with(".age"));
    assert_eq!(uploaded["plaintext_size"], payload.len());

    // The unlock window is process-wide: a second client can use it without
    // receiving any token or repeating the password.
    v2_unlock(&admin, &base_url, "v2-flow").await;
    let list = other_client
        .get(format!("{base_url}/v2/inbox/v2-flow/list"))
        .send()
        .await
        .unwrap();
    assert_eq!(list.status(), StatusCode::OK);
    let listed: Value = list.json().await.unwrap();
    let entries = listed.as_array().unwrap();
    assert_eq!(entries.len(), 1);
    let entry = &entries[0];
    assert_eq!(entry["path"], file_path);
    assert_eq!(entry["filename"], "reporte-ñ.txt");
    assert_eq!(entry["origin"], "browser");
    let ciphertext_size = entry["ciphertext_size"].as_u64().unwrap();
    assert!(ciphertext_size > payload.len() as u64);
    assert!(entry.get("size").is_none());

    let metadata = other_client
        .get(format!("{base_url}/v2/inbox/v2-flow/metadata"))
        .query(&[("path", &file_path)])
        .send()
        .await
        .unwrap();
    assert_eq!(metadata.status(), StatusCode::OK);
    let metadata: Value = metadata.json().await.unwrap();
    assert_eq!(metadata["filename"], "reporte-ñ.txt");
    assert_eq!(metadata["origin"], "browser");
    assert_eq!(metadata["plaintext_size"], payload.len());
    assert_eq!(metadata["ciphertext_size"], ciphertext_size);
    assert_eq!(metadata["extended"]["tag"], "one");
    assert_eq!(metadata["extended"]["count"], 2);
    assert_eq!(metadata["extended"]["custom"], "extra-value");
    assert!(metadata.get("filesize").is_none());

    let download = other_client
        .get(format!("{base_url}/v2/inbox/v2-flow/download"))
        .query(&[("path", &file_path)])
        .send()
        .await
        .unwrap();
    assert_eq!(download.status(), StatusCode::OK);
    assert_eq!(download.headers()["accept-ranges"], "bytes");
    assert!(download.headers()["content-disposition"]
        .to_str()
        .unwrap()
        .contains("filename*=UTF-8''reporte-%C3%B1.txt"));
    assert_eq!(download.bytes().await.unwrap().as_ref(), payload.as_slice());

    let deleted = other_client
        .delete(format!("{base_url}/v2/inbox/v2-flow/delete"))
        .query(&[("path", &file_path)])
        .send()
        .await
        .unwrap();
    assert_eq!(deleted.status(), StatusCode::OK);
    let raw_list: Value = other_client
        .get(format!("{base_url}/v2/inbox/v2-flow/raw/list"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(raw_list, json!([]));

    let lock = admin
        .post(format!("{base_url}/v2/inbox/v2-flow/lock"))
        .send()
        .await
        .unwrap();
    assert_eq!(lock.status(), StatusCode::OK);
    let (status, code, _) = error_code(
        other_client
            .get(format!("{base_url}/v2/inbox/v2-flow/list"))
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::UNAUTHORIZED, "vault_locked")
    );

    let (status, code, _) = error_code(
        admin
            .post(format!("{base_url}/v2/inbox/v2-flow/lock"))
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::NOT_FOUND, "vault_not_unlocked")
    );
}

#[tokio::test]
async fn v2_root_upload_uses_explicit_filename_and_returns_storage_path() {
    let (base_url, _dir) = common::setup_app().await;
    let client = reqwest::Client::new();
    v2_create(
        &client,
        &base_url,
        "root-vault",
        json!({"allow_subfolders": true}),
    )
    .await;
    let form = reqwest::multipart::Form::new()
        .text("filename", "explicit.txt")
        .part(
            "file",
            reqwest::multipart::Part::bytes(b"payload".to_vec()).file_name("part.bin"),
        );
    let uploaded: Value = v2_upload(&client, &base_url, "root-vault", &[], form)
        .await
        .json()
        .await
        .unwrap();
    let path = uploaded["path"].as_str().unwrap();
    assert!(path.starts_with("drop-") && path.ends_with(".age"));
    assert_eq!(uploaded["plaintext_size"], 7);
    v2_unlock(&client, &base_url, "root-vault").await;
    let list: Value = client
        .get(format!("{base_url}/v2/inbox/root-vault/list"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list[0]["filename"], "explicit.txt");

    // A failing upload with the same query subpath never creates a deposit.
    for bad_path in ["../escape", ".hidden", "docs/.secret"] {
        let bad_subfolder = v2_upload(
            &client,
            &base_url,
            "root-vault",
            &[("path", bad_path)],
            reqwest::multipart::Form::new().part(
                "file",
                reqwest::multipart::Part::bytes(b"nope".to_vec()).file_name("x.txt"),
            ),
        )
        .await;
        let (status, code, _) = error_code(bad_subfolder).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_path}");
        assert_eq!(code, "invalid_path", "{bad_path}");
    }
}

#[tokio::test]
async fn v2_structured_errors_cover_json_routes_and_methods() {
    let (base_url, _dir) = common::setup_app().await;
    let client = reqwest::Client::new();

    let unknown = client
        .post(format!("{base_url}/v2/inbox"))
        .json(&json!({"name":"v","password":"p","unknown":true}))
        .send()
        .await
        .unwrap();
    let (status, code, message) = error_code(unknown).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(code, "invalid_request");
    assert!(!message.is_empty());

    let malformed = client
        .post(format!("{base_url}/v2/inbox"))
        .header("content-type", "application/json")
        .body("{broken json")
        .send()
        .await
        .unwrap();
    let (status, code, _) = error_code(malformed).await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::BAD_REQUEST, "invalid_json")
    );

    let no_content_type = client
        .post(format!("{base_url}/v2/inbox"))
        .body("{}")
        .send()
        .await
        .unwrap();
    let (status, code, _) = error_code(no_content_type).await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::UNSUPPORTED_MEDIA_TYPE, "unsupported_media_type")
    );

    let missing_route = client
        .get(format!("{base_url}/v2/does-not-exist"))
        .send()
        .await
        .unwrap();
    let (status, code, _) = error_code(missing_route).await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::NOT_FOUND, "route_not_found")
    );

    let wrong_method = client
        .put(format!("{base_url}/v2/inbox"))
        .send()
        .await
        .unwrap();
    let (status, code, _) = error_code(wrong_method).await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed")
    );

    v2_create(&client, &base_url, "err-vault", json!({})).await;
    let missing_password = client
        .post(format!("{base_url}/v2/inbox/err-vault/unlock"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    let (status, code, _) = error_code(missing_password).await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, "invalid_request")
    );

    let missing_path = client
        .get(format!("{base_url}/v2/inbox/err-vault/download"))
        .send()
        .await
        .unwrap();
    let (status, code, _) = error_code(missing_path).await;
    assert_eq!(
        (status, code.as_str()),
        (StatusCode::BAD_REQUEST, "missing_path")
    );
}

#[tokio::test]
async fn v2_and_v1_routes_share_the_same_global_state_and_files() {
    let (base_url, _dir) = common::setup_app().await;
    let client = reqwest::Client::new();
    v2_create(
        &client,
        &base_url,
        "shared-vault",
        json!({"allow_subfolders": true}),
    )
    .await;
    let form = reqwest::multipart::Form::new()
        .text("filename", "shared.txt")
        .part(
            "file",
            reqwest::multipart::Part::bytes(b"shared content".to_vec()).file_name("shared.txt"),
        );
    let uploaded: Value = v2_upload(&client, &base_url, "shared-vault", &[], form)
        .await
        .json()
        .await
        .unwrap();
    let path = uploaded["path"].as_str().unwrap();

    let unlock = client
        .post(format!("{base_url}/inbox/shared-vault/unlock"))
        .json(&json!({"password":"s3cret-password"}))
        .send()
        .await
        .unwrap();
    assert_eq!(unlock.status(), StatusCode::OK);
    // The legacy route can read what v2 uploaded and serves its old DTO shape.
    let legacy_download = client
        .get(format!("{base_url}/inbox/shared-vault/download/{path}"))
        .send()
        .await
        .unwrap();
    assert_eq!(legacy_download.status(), StatusCode::OK);
    assert_eq!(
        legacy_download.bytes().await.unwrap().as_ref(),
        b"shared content"
    );
    let v2_download = client
        .get(format!("{base_url}/v2/inbox/shared-vault/download"))
        .query(&[("path", path)])
        .send()
        .await
        .unwrap();
    assert_eq!(v2_download.status(), StatusCode::OK);
    assert_eq!(
        v2_download.bytes().await.unwrap().as_ref(),
        b"shared content"
    );
}

#[tokio::test]
async fn v2_legacy_config_without_permissions_fails_closed_without_rewriting() {
    let dir = tempfile::tempdir().unwrap();
    let vault_dir = dir.path().join("legacy-no-permissions");
    std::fs::create_dir_all(&vault_dir).unwrap();
    let public_key = age_inbox::crypto::derive_keys("pw", "legacy-no-permissions")
        .unwrap()
        .recipient
        .to_string();
    let original = format!("inbox-name: legacy-no-permissions\npublic-key: {public_key}\n");
    std::fs::write(vault_dir.join(".inbox-age.config"), &original).unwrap();
    let state = age_inbox_server::api::AppState::new(dir.path().to_path_buf());
    let (base_url, _dir) = common::serve_app(state, dir).await;
    let client = reqwest::Client::new();
    let config = client
        .get(format!("{base_url}/v2/inbox/legacy-no-permissions/config"))
        .send()
        .await
        .unwrap();
    let (status, code, _) = error_code(config).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(code, "vault_permissions_missing");
    let upload = v2_upload(
        &client,
        &base_url,
        "legacy-no-permissions",
        &[],
        reqwest::multipart::Form::new().part(
            "file",
            reqwest::multipart::Part::bytes(b"x".to_vec()).file_name("x.txt"),
        ),
    )
    .await;
    let (status, code, _) = error_code(upload).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(code, "vault_permissions_missing");
    assert_eq!(
        std::fs::read_to_string(Path::new(&vault_dir).join(".inbox-age.config")).unwrap(),
        original
    );
}

#[tokio::test]
async fn v2_metadata_nests_extended_fields_and_cannot_spoof_sizes() {
    let (base_url, _dir) = common::setup_app().await;
    let client = reqwest::Client::new();
    v2_create(&client, &base_url, "meta-vault", json!({})).await;

    let extended_form = reqwest::multipart::Form::new()
        .text("filename", "extended.txt")
        .text(
            "extended",
            r#"{"ciphertext_size":"999","plaintext_size":"evil","extra":"kept"}"#,
        )
        .part(
            "file",
            reqwest::multipart::Part::bytes(b"12345".to_vec()).file_name("extended.txt"),
        );
    let uploaded: Value = v2_upload(&client, &base_url, "meta-vault", &[], extended_form)
        .await
        .json()
        .await
        .unwrap();
    let extended_path = uploaded["path"].as_str().unwrap().to_string();

    let named_form = reqwest::multipart::Form::new()
        .text("filename", "named.txt")
        .text("ciphertext_size", "777")
        .text("plaintext_size", "bad")
        .part(
            "file",
            reqwest::multipart::Part::bytes(b"123456".to_vec()).file_name("named.txt"),
        );
    let uploaded: Value = v2_upload(&client, &base_url, "meta-vault", &[], named_form)
        .await
        .json()
        .await
        .unwrap();
    let named_path = uploaded["path"].as_str().unwrap().to_string();

    v2_unlock(&client, &base_url, "meta-vault").await;
    let expected_len = 5u64;
    let metadata_response = client
        .get(format!("{base_url}/v2/inbox/meta-vault/metadata"))
        .query(&[("path", &extended_path)])
        .send()
        .await
        .unwrap();
    assert_eq!(metadata_response.status(), StatusCode::OK);
    let metadata: Value = metadata_response.json().await.unwrap();
    assert_eq!(metadata["plaintext_size"], expected_len);
    assert!(metadata["ciphertext_size"].as_u64().unwrap() > expected_len);
    assert_eq!(metadata["extended"]["ciphertext_size"], "999");
    assert_eq!(metadata["extended"]["plaintext_size"], "evil");
    assert_eq!(metadata["extended"]["extra"], "kept");

    let metadata: Value = client
        .get(format!("{base_url}/v2/inbox/meta-vault/metadata"))
        .query(&[("path", &named_path)])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(metadata["plaintext_size"], 6);
    assert!(metadata["ciphertext_size"].as_u64().unwrap() > 6);
    assert_eq!(metadata["extended"]["ciphertext_size"], "777");
    assert_eq!(metadata["extended"]["plaintext_size"], "bad");
}

#[tokio::test]
async fn v2_invalid_utf8_path_returns_structured_json_error() {
    let (base_url, _dir) = common::setup_app().await;
    let client = reqwest::Client::new();
    for endpoint in ["config", "list", "raw/list"] {
        let response = client
            .get(format!("{base_url}/v2/inbox/%FF/{endpoint}"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{endpoint}");
        assert!(
            response
                .headers()
                .get("content-type")
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.starts_with("application/json")),
            "{endpoint} did not return JSON"
        );
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["error"]["code"], "invalid_path", "{endpoint}");
    }
}

#[tokio::test]
async fn v2_json_body_limit_maps_to_payload_too_large_and_v1_stays_plain_text() {
    let (base_url, _dir) = common::setup_app_with_body_limit(256).await;
    let client = reqwest::Client::new();
    let large = "x".repeat(4_096);
    let v2 = client
        .post(format!("{base_url}/v2/inbox"))
        .json(&json!({"name": "v", "password": large}))
        .send()
        .await
        .unwrap();
    assert_eq!(v2.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let body: Value = v2.json().await.unwrap();
    assert_eq!(body["error"]["code"], "payload_too_large");

    let v1 = client
        .post(format!("{base_url}/inbox"))
        .json(&json!({"name": "v", "password": large}))
        .send()
        .await
        .unwrap();
    assert_eq!(v1.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(
        v1.headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("text/plain")),
        "legacy extractor rejection should remain plain text"
    );
    let text = v1.text().await.unwrap();
    assert!(!text.contains("\"error\""), "{text}");
}

#[tokio::test]
async fn v2_fallbacks_are_scoped_and_do_not_change_legacy_unknown_routes() {
    let (base_url, _dir) = common::setup_app().await;
    let client = reqwest::Client::new();
    let v1_missing = client
        .get(format!("{base_url}/inbox/nope/nope"))
        .send()
        .await
        .unwrap();
    assert_eq!(v1_missing.status(), StatusCode::NOT_FOUND);
    let body = v1_missing.text().await.unwrap();
    assert!(!body.contains("route_not_found"), "{body}");

    let v1_method = client
        .put(format!("{base_url}/inbox"))
        .send()
        .await
        .unwrap();
    assert_eq!(v1_method.status(), StatusCode::METHOD_NOT_ALLOWED);
    let body = v1_method.text().await.unwrap();
    assert!(!body.contains("method_not_allowed"), "{body}");

    let v2_missing = client
        .get(format!("{base_url}/v2/nope"))
        .send()
        .await
        .unwrap();
    assert_eq!(v2_missing.status(), StatusCode::NOT_FOUND);
    let body: Value = v2_missing.json().await.unwrap();
    assert_eq!(body["error"]["code"], "route_not_found");
}
