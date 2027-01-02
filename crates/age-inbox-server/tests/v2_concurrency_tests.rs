mod common;

use age_inbox_server::api::AppState;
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
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::with_stream_concurrency(dir.path().to_path_buf(), 1).unwrap();
    let (base_url, _dir) = common::serve_app(state, dir).await;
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
    // More aborts than the server's single stream permit.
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

async fn open_raw_download(base_url: &str, target: &str) -> tokio::net::TcpStream {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let address = base_url.trim_start_matches("http://");
    let mut socket = tokio::net::TcpStream::connect(address).await.unwrap();
    let request = format!("GET {target} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n");
    socket.write_all(request.as_bytes()).await.unwrap();
    let mut header = Vec::new();
    let mut buffer = [0u8; 1024];
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let read = socket.read(&mut buffer).await.unwrap();
            assert!(read > 0, "connection closed before response headers");
            header.extend_from_slice(&buffer[..read]);
            if header.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
    })
    .await
    .expect("raw download did not start");
    assert!(
        header.starts_with(b"HTTP/1.1 200"),
        "unexpected raw response: {}",
        String::from_utf8_lossy(&header)
    );
    socket
}

async fn assert_upload_waits_for_raw_download(
    client: &reqwest::Client,
    base_url: &str,
    raw_target: &str,
) {
    let socket = open_raw_download(base_url, raw_target).await;
    let client_for_upload = client.clone();
    let base_url_for_upload = base_url.to_string();
    let mut upload = tokio::spawn(async move {
        client_for_upload
            .post(format!(
                "{base_url_for_upload}/v2/inbox/concurrent-vault/upload"
            ))
            .multipart(Form::new().text("filename", "queued.txt").part(
                "file",
                Part::bytes(b"queued".to_vec()).file_name("queued.txt"),
            ))
            .send()
            .await
            .unwrap()
    });
    assert!(
        tokio::time::timeout(Duration::from_millis(200), &mut upload)
            .await
            .is_err(),
        "upload completed while the shared stream slot was held by a raw download"
    );
    drop(socket);
    let response = tokio::time::timeout(Duration::from_secs(5), upload)
        .await
        .expect("upload did not resume after the raw download closed")
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn raw_downloads_share_stream_slots_with_uploads() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::with_stream_concurrency(dir.path().to_path_buf(), 1).unwrap();
    let (base_url, dir) = common::serve_app(state, dir).await;
    let client = reqwest::Client::new();
    create_vault(&client, &base_url).await;
    let uploaded: Value = client
        .post(format!("{base_url}/v2/inbox/concurrent-vault/upload"))
        .multipart(
            Form::new()
                .text("filename", "raw.bin")
                .part("file", Part::bytes(vec![1u8; 32]).file_name("raw.bin")),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let path = uploaded["path"].as_str().unwrap().to_string();
    let payload_path = dir.path().join("concurrent-vault").join(&path);
    std::fs::File::create(&payload_path)
        .unwrap()
        .set_len(32 * 1024 * 1024)
        .unwrap();
    let encoded_path = path.replace('/', "%2F");
    let raw_payload_target = format!("/v2/inbox/concurrent-vault/raw/download?path={encoded_path}");
    assert_upload_waits_for_raw_download(&client, &base_url, &raw_payload_target).await;

    let sidecar_path = dir
        .path()
        .join("concurrent-vault")
        .join(path.replace(".age", ".meta.age"));
    std::fs::File::create(&sidecar_path)
        .unwrap()
        .set_len(32 * 1024 * 1024)
        .unwrap();
    let raw_metadata_target =
        format!("/v2/inbox/concurrent-vault/raw/metadata?path={encoded_path}");
    assert_upload_waits_for_raw_download(&client, &base_url, &raw_metadata_target).await;
}

#[test]
fn invalid_max_concurrent_streams_aborts_startup() {
    let binary = std::env::var("CARGO_BIN_EXE_age-inbox-server")
        .expect("binary path env var is set by cargo for integration tests");
    for value in ["0", "", "not-a-number"] {
        let vaults = tempfile::tempdir().unwrap();
        let output = std::process::Command::new(&binary)
            .args([
                "--host",
                "127.0.0.1",
                "--port",
                "0",
                "--vaults-dir",
                vaults.path().to_str().unwrap(),
            ])
            .env("MAX_CONCURRENT_STREAMS", value)
            .env_remove("RUST_LOG")
            .output()
            .expect("server process starts");
        assert!(!output.status.success(), "{value:?} should fail startup");
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let combined = format!("{stdout}\n{stderr}");
        assert!(
            combined.contains("Invalid server configuration")
                && combined.contains("MAX_CONCURRENT_STREAMS"),
            "missing configuration error for {value:?}: {combined}"
        );
        assert!(
            !combined.to_ascii_lowercase().contains("panicked"),
            "server panicked for {value:?}: {combined}"
        );
    }
}
