mod common;

use axum::http::StatusCode;
use reqwest::multipart::{Form, Part};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::time::Duration;

async fn create_vault(client: &reqwest::Client, base_url: &str) {
    let response = client
        .post(format!("{base_url}/v2/inbox"))
        .json(&json!({
            "name": "concurrent-vault",
            "password": "pw",
            "permissions": {"allow_subfolders": true}
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn concurrent_uploads_create_distinct_complete_deposits() {
    let (base_url, _dir) = common::setup_app().await;
    let client = reqwest::Client::new();
    create_vault(&client, &base_url).await;
    let mut handles = Vec::new();
    for index in 0..8u32 {
        let client = client.clone();
        let base_url = base_url.clone();
        handles.push(tokio::spawn(async move {
            let payload: Vec<u8> = (0..200_000u32)
                .map(|i| ((i * 17 + index * 31) % 251) as u8)
                .collect();
            let response = client
                .post(format!("{base_url}/v2/inbox/concurrent-vault/upload"))
                .query(&[("path", format!("batch-{index}"))])
                .multipart(
                    Form::new()
                        .text("filename", format!("file-{index}.bin"))
                        .part(
                            "file",
                            Part::bytes(payload.clone()).file_name(format!("file-{index}.bin")),
                        ),
                )
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let uploaded: Value = response.json().await.unwrap();
            assert_eq!(uploaded["plaintext_size"], payload.len());
            (
                index,
                uploaded["path"].as_str().unwrap().to_string(),
                payload,
            )
        }));
    }
    let mut results = Vec::new();
    let mut paths = HashSet::new();
    for handle in handles {
        let (index, path, payload) = handle.await.unwrap();
        assert!(paths.insert(path.clone()), "duplicate upload path {path}");
        assert!(path.starts_with(&format!("batch-{index}/")));
        results.push((path, payload));
    }

    let unlock = client
        .post(format!("{base_url}/v2/inbox/concurrent-vault/unlock"))
        .json(&json!({"password": "pw"}))
        .send()
        .await
        .unwrap();
    assert_eq!(unlock.status(), StatusCode::OK);
    let raw_list: Value = client
        .get(format!("{base_url}/v2/inbox/concurrent-vault/raw/list"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(raw_list.as_array().unwrap().len(), 8);

    // Verify each deposit decrypts to the payload uploaded by its request.
    for (path, payload) in results {
        let download = client
            .get(format!("{base_url}/v2/inbox/concurrent-vault/download"))
            .query(&[("path", &path)])
            .send()
            .await
            .unwrap();
        assert_eq!(download.status(), StatusCode::OK);
        let bytes = download.bytes().await.unwrap();
        assert_eq!(bytes.as_ref(), payload.as_slice(), "{path}");
    }
}

#[tokio::test]
async fn aborted_download_clients_release_stream_slots() {
    let (base_url, _dir) = common::setup_app().await;
    let client = reqwest::Client::new();
    create_vault(&client, &base_url).await;
    let payload: Vec<u8> = (0..3 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
    let upload: Value = client
        .post(format!("{base_url}/v2/inbox/concurrent-vault/upload"))
        .multipart(
            Form::new()
                .text("filename", "large.bin")
                .part("file", Part::bytes(payload).file_name("large.bin")),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let path = upload["path"].as_str().unwrap();
    let unlock = client
        .post(format!("{base_url}/v2/inbox/concurrent-vault/unlock"))
        .json(&json!({"password": "pw"}))
        .send()
        .await
        .unwrap();
    assert_eq!(unlock.status(), StatusCode::OK);

    let address = base_url.trim_start_matches("http://");
    let target = format!(
        "/v2/inbox/concurrent-vault/download?path={}",
        path.replace('/', "%2F")
    );
    // More aborts than the server's stream concurrency permit count (16).
    for _ in 0..20 {
        let mut socket = tokio::net::TcpStream::connect(address).await.unwrap();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let request = format!(
            "GET {target} HTTP/1.1\r\nHost: {address}\r\nRange: bytes=0-{}\r\nConnection: close\r\n\r\n",
            payload_len(path)
        );
        socket.write_all(request.as_bytes()).await.unwrap();
        let mut junk = [0u8; 1024];
        let _ = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut junk)).await;
        drop(socket);
    }
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Every stream permit must have been returned; this would otherwise block
    // indefinitely once all 16 permits were leaked.
    let response = tokio::time::timeout(
        Duration::from_secs(5),
        client
            .get(format!("{base_url}/v2/inbox/concurrent-vault/download"))
            .query(&[("path", path)])
            .header("Range", "bytes=0-9")
            .send(),
    )
    .await
    .expect("server stream slots were not released")
    .unwrap();
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(response.bytes().await.unwrap().len(), 10);
}

fn payload_len(path: &str) -> usize {
    // All deposits in this test are the same 3 MiB plaintext.
    let _ = path;
    3 * 1024 * 1024 - 1
}

#[tokio::test]
async fn concurrent_uploads_to_the_same_new_subfolder_all_succeed() {
    let (base_url, _dir) = common::setup_app().await;
    let client = reqwest::Client::new();
    create_vault(&client, &base_url).await;
    for round in 0..3 {
        let subdir = format!("shared/round-{round}/nested");
        let mut handles = Vec::new();
        for index in 0..12u32 {
            let client = client.clone();
            let base_url = base_url.clone();
            let subdir = subdir.clone();
            handles.push(tokio::spawn(async move {
                let response = client
                    .post(format!("{base_url}/v2/inbox/concurrent-vault/upload"))
                    .query(&[("path", subdir.as_str())])
                    .multipart(
                        Form::new()
                            .text("filename", format!("same-folder-{index}.txt"))
                            .part(
                                "file",
                                Part::bytes(format!("payload-{index}").into_bytes())
                                    .file_name(format!("same-folder-{index}.txt")),
                            ),
                    )
                    .send()
                    .await
                    .unwrap();
                response.status()
            }));
        }
        for handle in handles {
            assert_eq!(handle.await.unwrap(), StatusCode::OK);
        }
    }
    let unlock = client
        .post(format!("{base_url}/v2/inbox/concurrent-vault/unlock"))
        .json(&json!({"password": "pw"}))
        .send()
        .await
        .unwrap();
    assert_eq!(unlock.status(), StatusCode::OK);
    let listed: Value = client
        .get(format!("{base_url}/v2/inbox/concurrent-vault/list"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listed.as_array().unwrap().len(), 36);
}
