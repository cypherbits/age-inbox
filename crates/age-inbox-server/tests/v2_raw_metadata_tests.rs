mod common;

use axum::http::StatusCode;
use reqwest::multipart::{Form, Part};
use serde_json::{json, Value};

async fn create_vault(client: &reqwest::Client, base_url: &str, name: &str, permissions: Value) {
    let response = client
        .post(format!("{base_url}/v2/inbox"))
        .json(&json!({"name": name, "password": "pw", "permissions": permissions}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

async fn upload(
    client: &reqwest::Client,
    base_url: &str,
    vault: &str,
    subfolder: Option<&str>,
) -> String {
    let form = Form::new()
        .text("filename", "report.txt")
        .text("origin", "tests")
        .part(
            "file",
            Part::bytes(b"metadata sidecar payload".to_vec()).file_name("report.txt"),
        );
    let mut request = client.post(format!("{base_url}/v2/inbox/{vault}/upload"));
    if let Some(subfolder) = subfolder {
        request = request.query(&[("path", subfolder)]);
    }
    let response = request.multipart(form).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.json::<Value>().await.unwrap()["path"]
        .as_str()
        .unwrap()
        .to_string()
}

async fn download_metadata_raw(
    client: &reqwest::Client,
    base_url: &str,
    vault: &str,
    path: &str,
    range: Option<&str>,
) -> reqwest::Response {
    let mut request = client
        .get(format!("{base_url}/v2/inbox/{vault}/raw/metadata"))
        .query(&[("path", path)]);
    if let Some(range) = range {
        request = request.header("Range", range);
    }
    request.send().await.unwrap()
}

#[tokio::test]
async fn raw_metadata_download_streams_the_exact_sidecar_without_unlock() {
    let (base_url, dir) = common::setup_app().await;
    let client = reqwest::Client::new();
    common::create_vault(&client, &base_url, true).await;
    let path = upload(&client, &base_url, "testvault", Some("reports")).await;
    assert!(path.starts_with("reports/drop-"));
    assert!(path.ends_with(".age"));

    let sidecar_relative = format!("{}.meta.age", path.strip_suffix(".age").unwrap());
    let sidecar_disk = dir.path().join("testvault").join(&sidecar_relative);
    let expected = std::fs::read(&sidecar_disk).unwrap();
    let sidecar_name = sidecar_relative.rsplit('/').next().unwrap();

    let response = download_metadata_raw(&client, &base_url, "testvault", &path, None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()["content-type"],
        "application/octet-stream"
    );
    assert_eq!(
        response.headers()["content-disposition"],
        format!("attachment; filename=\"{sidecar_name}\"")
    );
    assert_eq!(
        response.headers()["content-length"],
        expected.len().to_string()
    );
    assert_eq!(response.headers()["accept-ranges"], "bytes");
    assert!(response.headers().get("cache-control").is_none());
    assert_eq!(
        response.bytes().await.unwrap().as_ref(),
        expected.as_slice()
    );

    let response =
        download_metadata_raw(&client, &base_url, "testvault", &path, Some("bytes=0-31")).await;
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        response.headers()["content-range"],
        format!("bytes 0-31/{}", expected.len())
    );
    assert_eq!(response.headers()["content-length"], "32");
    assert_eq!(response.bytes().await.unwrap().as_ref(), &expected[..32]);

    let response = download_metadata_raw(
        &client,
        &base_url,
        "testvault",
        &path,
        Some(&format!("bytes={}-", expected.len())),
    )
    .await;
    assert_eq!(response.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(
        response.headers()["content-range"],
        format!("bytes */{}", expected.len())
    );
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["error"]["code"], "range_not_satisfiable");
}

#[tokio::test]
async fn raw_metadata_download_requires_both_permissions() {
    let (base_url, _dir) = common::setup_app().await;
    let client = reqwest::Client::new();

    create_vault(
        &client,
        &base_url,
        "no-metadata",
        json!({"allow_metadata": false}),
    )
    .await;
    let path = upload(&client, &base_url, "no-metadata", None).await;
    let response = download_metadata_raw(&client, &base_url, "no-metadata", &path, None).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response.json::<Value>().await.unwrap()["error"]["code"],
        "permission_denied"
    );
    let raw_payload = client
        .get(format!("{base_url}/v2/inbox/no-metadata/raw/download"))
        .query(&[("path", path.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(raw_payload.status(), StatusCode::OK);

    create_vault(
        &client,
        &base_url,
        "no-download",
        json!({"allow_download": false}),
    )
    .await;
    let path = upload(&client, &base_url, "no-download", None).await;
    let response = download_metadata_raw(&client, &base_url, "no-download", &path, None).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response.json::<Value>().await.unwrap()["error"]["code"],
        "permission_denied"
    );
}

#[tokio::test]
async fn raw_metadata_download_reports_missing_sidecars_and_rejects_sidecar_paths() {
    let (base_url, dir) = common::setup_app().await;
    let client = reqwest::Client::new();
    common::create_vault(&client, &base_url, false).await;
    let path = upload(&client, &base_url, "testvault", None).await;

    let sidecar_relative = format!("{}.meta.age", path.strip_suffix(".age").unwrap());
    let response =
        download_metadata_raw(&client, &base_url, "testvault", &sidecar_relative, None).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        response.json::<Value>().await.unwrap()["error"]["code"],
        "invalid_path"
    );

    let sidecar_disk = dir.path().join("testvault").join(&sidecar_relative);
    std::fs::remove_file(sidecar_disk).unwrap();
    let response = download_metadata_raw(&client, &base_url, "testvault", &path, None).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        response.json::<Value>().await.unwrap()["error"]["code"],
        "metadata_not_found"
    );

    let response = client
        .get(format!("{base_url}/v2/inbox/testvault/raw/metadata"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        response.json::<Value>().await.unwrap()["error"]["code"],
        "missing_path"
    );
}
