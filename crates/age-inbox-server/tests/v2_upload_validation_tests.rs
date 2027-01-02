mod common;

use axum::http::StatusCode;
use reqwest::multipart::{Form, Part};
use serde_json::{json, Value};

async fn create_v2(client: &reqwest::Client, base_url: &str, allow_subfolders: bool) -> String {
    let response = client
        .post(format!("{base_url}/v2/inbox"))
        .json(&json!({
            "name": "upload-vault",
            "password": "upload-password",
            "permissions": {"allow_subfolders": allow_subfolders}
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    "upload-vault".to_string()
}

async fn upload(
    client: &reqwest::Client,
    base_url: &str,
    name: &str,
    form: Form,
) -> reqwest::Response {
    client
        .post(format!("{base_url}/v2/inbox/{name}/upload"))
        .multipart(form)
        .send()
        .await
        .unwrap()
}

async fn expect_error(response: reqwest::Response, status: StatusCode, code: &str) {
    let actual_status = response.status();
    let body: Value = response.json().await.unwrap_or_else(|_| json!({}));
    assert_eq!(actual_status, status, "body: {body}");
    assert_eq!(body["error"]["code"], code, "body: {body}");
}

fn assert_no_deposits(dir: &std::path::Path) {
    let vault = dir.join("upload-vault");
    let mut names: Vec<String> = std::fs::read_dir(&vault)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    names.sort();
    assert_eq!(names, vec![".inbox-age.config".to_string()]);
}

fn tiny_file(name: &str, bytes: &[u8]) -> Part {
    Part::bytes(bytes.to_vec()).file_name(name.to_string())
}

#[tokio::test]
async fn v2_upload_rejects_multiple_files_and_cleans_up_partial_payload() {
    let (base_url, dir) = common::setup_app().await;
    let client = reqwest::Client::new();
    let name = create_v2(&client, &base_url, false).await;
    let form = Form::new()
        .part("file", tiny_file("first.bin", &vec![7u8; 100_000]))
        .part("file", tiny_file("second.bin", &[8u8; 10]));
    let response = upload(&client, &base_url, &name, form).await;
    expect_error(response, StatusCode::BAD_REQUEST, "invalid_multipart").await;
    assert_no_deposits(dir.path());
}

#[tokio::test]
async fn v2_upload_rejects_duplicate_reserved_and_ambiguous_metadata() {
    let (base_url, dir) = common::setup_app().await;
    let client = reqwest::Client::new();
    let name = create_v2(&client, &base_url, false).await;

    let duplicate_filename = Form::new()
        .text("filename", "a.txt")
        .text("filename", "b.txt")
        .part("file", tiny_file("a.txt", b"x"));
    expect_error(
        upload(&client, &base_url, &name, duplicate_filename).await,
        StatusCode::BAD_REQUEST,
        "invalid_multipart",
    )
    .await;

    let reserved = Form::new()
        .text("extended", r#"{"filesize":5}"#)
        .part("file", tiny_file("a.txt", b"x"));
    expect_error(
        upload(&client, &base_url, &name, reserved).await,
        StatusCode::BAD_REQUEST,
        "invalid_metadata",
    )
    .await;

    let invalid_json = Form::new()
        .text("extended", "{not json")
        .part("file", tiny_file("a.txt", b"x"));
    expect_error(
        upload(&client, &base_url, &name, invalid_json).await,
        StatusCode::BAD_REQUEST,
        "invalid_metadata",
    )
    .await;

    let collision = Form::new()
        .text("extended", r#"{"tag":"json"}"#)
        .text("tag", "form")
        .part("file", tiny_file("a.txt", b"x"));
    expect_error(
        upload(&client, &base_url, &name, collision).await,
        StatusCode::BAD_REQUEST,
        "invalid_metadata",
    )
    .await;

    let duplicate_extra = Form::new()
        .text("tag", "one")
        .text("tag", "two")
        .part("file", tiny_file("a.txt", b"x"));
    expect_error(
        upload(&client, &base_url, &name, duplicate_extra).await,
        StatusCode::BAD_REQUEST,
        "invalid_metadata",
    )
    .await;
    assert_no_deposits(dir.path());
}

#[tokio::test]
async fn v2_upload_requires_one_named_file_and_respects_field_and_metadata_limits() {
    let (base_url, dir) = common::setup_app().await;
    let client = reqwest::Client::new();
    let name = create_v2(&client, &base_url, false).await;

    let missing_file = Form::new().text("filename", "empty.txt");
    expect_error(
        upload(&client, &base_url, &name, missing_file).await,
        StatusCode::BAD_REQUEST,
        "missing_file",
    )
    .await;

    let missing_name = Form::new().part("file", Part::bytes(b"x".to_vec()));
    expect_error(
        upload(&client, &base_url, &name, missing_name).await,
        StatusCode::BAD_REQUEST,
        "missing_filename",
    )
    .await;

    let oversized_field = Form::new()
        .text("origin", "x".repeat(64 * 1024 + 1))
        .part("file", tiny_file("a.txt", b"x"));
    expect_error(
        upload(&client, &base_url, &name, oversized_field).await,
        StatusCode::PAYLOAD_TOO_LARGE,
        "payload_too_large",
    )
    .await;

    let mut oversized_metadata = Form::new().text("filename", "big.txt");
    for index in 0..5 {
        oversized_metadata = oversized_metadata.text(format!("field_{index}"), "x".repeat(60_000));
    }
    oversized_metadata = oversized_metadata.part("file", tiny_file("big.txt", b"payload"));
    expect_error(
        upload(&client, &base_url, &name, oversized_metadata).await,
        StatusCode::PAYLOAD_TOO_LARGE,
        "payload_too_large",
    )
    .await;

    let non_multipart = client
        .post(format!("{base_url}/v2/inbox/{name}/upload"))
        .body("plain body")
        .send()
        .await
        .unwrap();
    expect_error(
        non_multipart,
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "unsupported_media_type",
    )
    .await;

    let invalid_utf8 = Form::new()
        .part("origin", Part::bytes(vec![0xff, 0xfe]))
        .part("file", tiny_file("a.txt", b"x"));
    expect_error(
        upload(&client, &base_url, &name, invalid_utf8).await,
        StatusCode::BAD_REQUEST,
        "invalid_metadata",
    )
    .await;
    assert_no_deposits(dir.path());
}

#[tokio::test]
async fn v2_upload_enforces_cumulative_metadata_limits_and_cleans_partial_payloads() {
    let (base_url, dir) = common::setup_app().await;
    let client = reqwest::Client::new();
    let name = create_v2(&client, &base_url, false).await;

    let mut too_many_fields = Form::new();
    for index in 0..1025 {
        too_many_fields = too_many_fields.text(format!("field_{index}"), "x");
    }
    too_many_fields = too_many_fields.part("file", tiny_file("fields.txt", b"x"));
    expect_error(
        upload(&client, &base_url, &name, too_many_fields).await,
        StatusCode::PAYLOAD_TOO_LARGE,
        "payload_too_large",
    )
    .await;
    assert_no_deposits(dir.path());

    let mut too_many_bytes = Form::new();
    for index in 0..9 {
        too_many_bytes = too_many_bytes.text(format!("field_{index}"), "x".repeat(60_000));
    }
    too_many_bytes = too_many_bytes.part("file", tiny_file("bytes.txt", b"x"));
    expect_error(
        upload(&client, &base_url, &name, too_many_bytes).await,
        StatusCode::PAYLOAD_TOO_LARGE,
        "payload_too_large",
    )
    .await;
    assert_no_deposits(dir.path());

    let partial_payload = Form::new()
        .part("file", tiny_file("partial.bin", &vec![7u8; 100_000]))
        .text("origin", "x".repeat(64 * 1024 + 1));
    expect_error(
        upload(&client, &base_url, &name, partial_payload).await,
        StatusCode::PAYLOAD_TOO_LARGE,
        "payload_too_large",
    )
    .await;
    assert_no_deposits(dir.path());
}

#[tokio::test]
async fn v2_upload_uses_part_filename_fallback_and_rejects_disabled_subfolders() {
    let (base_url, _dir) = common::setup_app().await;
    let client = reqwest::Client::new();
    let name = create_v2(&client, &base_url, false).await;
    let fallback = Form::new()
        .text("filename", "   ")
        .part("file", tiny_file("from-part.txt", b"hello"));
    let response = upload(&client, &base_url, &name, fallback).await;
    assert_eq!(response.status(), StatusCode::OK);

    let subfolder = client
        .post(format!("{base_url}/v2/inbox/{name}/upload"))
        .query(&[("path", "docs")])
        .multipart(
            Form::new()
                .text("filename", "doc.txt")
                .part("file", tiny_file("doc.txt", b"hello")),
        )
        .send()
        .await
        .unwrap();
    expect_error(subfolder, StatusCode::FORBIDDEN, "subfolders_not_allowed").await;
}

#[tokio::test]
async fn v2_upload_body_limit_returns_413_and_cleans_temporary_files() {
    let (base_url, dir) = common::setup_app_with_body_limit(1024).await;
    let client = reqwest::Client::new();
    let name = create_v2(&client, &base_url, false).await;
    let response = upload(
        &client,
        &base_url,
        &name,
        Form::new().part("file", tiny_file("large.bin", &vec![42u8; 8_192])),
    )
    .await;
    expect_error(response, StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large").await;
    assert_no_deposits(dir.path());
}
