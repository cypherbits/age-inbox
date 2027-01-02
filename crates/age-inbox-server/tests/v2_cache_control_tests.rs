mod common;

use axum::http::StatusCode;
use reqwest::multipart::{Form, Part};
use serde_json::Value;

async fn upload(client: &reqwest::Client, base_url: &str) -> String {
    let form = Form::new().text("filename", "secret.txt").part(
        "file",
        Part::bytes(b"cache control payload".to_vec()).file_name("secret.txt"),
    );
    let response = client
        .post(format!("{base_url}/v2/inbox/testvault/upload"))
        .multipart(form)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.json::<Value>().await.unwrap()["path"]
        .as_str()
        .unwrap()
        .to_string()
}

fn assert_no_store(response: &reqwest::Response, context: &str) {
    assert_eq!(
        response
            .headers()
            .get("cache-control")
            .and_then(|value| value.to_str().ok()),
        Some("no-store"),
        "{context}"
    );
}

async fn expect_no_store(
    response: reqwest::Response,
    expected_status: StatusCode,
    context: &str,
) -> reqwest::Response {
    assert_eq!(response.status(), expected_status, "{context}");
    assert_no_store(&response, context);
    response
}

#[tokio::test]
async fn decrypted_reads_set_no_store_for_success_and_locked_errors() {
    let (base_url, _dir) = common::setup_app().await;
    let client = reqwest::Client::new();
    common::create_vault(&client, &base_url, true).await;
    let path = upload(&client, &base_url).await;

    let v1 = format!("{base_url}/inbox/testvault");
    let v2 = format!("{base_url}/v2/inbox/testvault");

    for (url, context) in [
        (format!("{v1}/list"), "v1 list locked"),
        (format!("{v1}/metadata/{path}"), "v1 metadata locked"),
        (format!("{v1}/download/{path}"), "v1 download locked"),
    ] {
        let response = client.get(url).send().await.unwrap();
        expect_no_store(response, StatusCode::UNAUTHORIZED, context).await;
    }
    for endpoint in ["list", "metadata", "download"] {
        let response = client
            .get(format!("{v2}/{endpoint}"))
            .query(&[("path", path.as_str())])
            .send()
            .await
            .unwrap();
        expect_no_store(
            response,
            StatusCode::UNAUTHORIZED,
            &format!("v2 {endpoint} locked"),
        )
        .await;
    }

    common::unlock_vault(&client, &base_url, "mypassword").await;

    let response = client.get(format!("{v1}/list")).send().await.unwrap();
    let response = expect_no_store(response, StatusCode::OK, "v1 list").await;
    assert_eq!(
        response
            .json::<Value>()
            .await
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let response = client.get(format!("{v2}/list")).send().await.unwrap();
    let response = expect_no_store(response, StatusCode::OK, "v2 list").await;
    assert_eq!(
        response
            .json::<Value>()
            .await
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        1
    );

    for (url, context) in [
        (format!("{v1}/metadata/{path}"), "v1 metadata"),
        (format!("{v1}/download/{path}"), "v1 download"),
    ] {
        let response = client.get(url).send().await.unwrap();
        expect_no_store(response, StatusCode::OK, context).await;
    }
    for endpoint in ["metadata", "download"] {
        let response = client
            .get(format!("{v2}/{endpoint}"))
            .query(&[("path", path.as_str())])
            .send()
            .await
            .unwrap();
        expect_no_store(response, StatusCode::OK, &format!("v2 {endpoint}")).await;
    }

    for (url, context) in [
        (format!("{v1}/download/{path}"), "v1 ranged download"),
        (format!("{v2}/download?path={path}"), "v2 ranged download"),
    ] {
        let response = client
            .get(url)
            .header("Range", "bytes=0-4")
            .send()
            .await
            .unwrap();
        let response = expect_no_store(response, StatusCode::PARTIAL_CONTENT, context).await;
        assert_eq!(response.headers()["content-range"], "bytes 0-4/21");
        assert_eq!(response.bytes().await.unwrap().as_ref(), b"cache");
    }

    for url in [
        format!("{v1}/raw/list"),
        format!("{v2}/raw/list"),
        format!("{v1}/raw/download/{path}"),
        format!("{v2}/raw/download?path={path}"),
    ] {
        let response = client.get(url).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            response.headers().get("cache-control").is_none(),
            "raw responses must not receive the decrypted-read header"
        );
    }
}
