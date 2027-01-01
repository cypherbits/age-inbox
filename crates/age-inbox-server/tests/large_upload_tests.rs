mod common;

use axum::http::StatusCode;

#[tokio::test]
async fn upload_large_file() {
    let (base_url, _dir) = common::setup_app().await;
    let client = reqwest::Client::new();
    common::create_vault(&client, &base_url, false).await;

    let large_data = vec![42u8; 3 * 1024 * 1024]; // 3 MiB

    let form = reqwest::multipart::Form::new()
        .text("filename", "large.txt")
        .part(
            "file",
            reqwest::multipart::Part::bytes(large_data.clone()).file_name("large.txt"),
        );

    let upload = client
        .post(format!("{}/v2/inbox/testvault/upload", base_url))
        .multipart(form)
        .send()
        .await
        .unwrap();
    assert_eq!(upload.status(), StatusCode::OK);
    let uploaded: serde_json::Value = upload.json().await.unwrap();
    let path = uploaded["path"].as_str().unwrap().to_string();
    assert_eq!(uploaded["plaintext_size"], large_data.len());

    common::unlock_vault(&client, &base_url, "mypassword").await;
    let download = client
        .get(format!("{}/v2/inbox/testvault/download", base_url))
        .query(&[("path", &path)])
        .send()
        .await
        .unwrap();
    assert_eq!(download.status(), StatusCode::OK);
    assert_eq!(
        download.bytes().await.unwrap().as_ref(),
        large_data.as_slice()
    );
}
