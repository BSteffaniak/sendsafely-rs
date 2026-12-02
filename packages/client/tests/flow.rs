//! End-to-end flows against an in-memory fake SendSafely server.
//!
//! The fake server stores encrypted S3 segments and messages exactly as
//! uploaded, so these tests exercise real encryption, segmentation,
//! signing, progress reporting, and decryption.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use sendsafely_client::{
    BytesSource, Client, ClientConfig, DownloadOptions, RetryPolicy, SendRequest, TransferEvent,
    VecSink,
};
use sendsafely_crypto::{Keycode, SecureLink, checksum};
use sendsafely_models::PackageCode;
use sendsafely_protocol::{HttpRequest, HttpResponse, Method};
use sendsafely_transport::{MockTransport, json_response};
use serde_json::{Value, json};

#[derive(Default)]
struct Server {
    files: BTreeMap<String, (String, u64, u64)>, // id -> (name, size, parts)
    segments: BTreeMap<(String, u64), Vec<u8>>,
    message: Option<String>,
    finalized_checksum: Option<String>,
    fail_s3_puts: bool,
    proxy_posts: usize,
}

const HOST: &str = "https://demo.sendsafely.test";
const CODE: &str = "PkgCode123";

fn ok(body: Value) -> Option<Result<HttpResponse, sendsafely_transport::TransportError>> {
    let mut map = body.as_object().cloned().unwrap_or_default();
    map.entry("response").or_insert(json!("SUCCESS"));
    Some(Ok(json_response(200, &Value::Object(map).to_string())))
}

fn body_json(req: &HttpRequest) -> Value {
    serde_json::from_slice(&req.body).unwrap_or(Value::Null)
}

fn package_json(server: &Server) -> Value {
    let files: Vec<Value> = server
        .files
        .iter()
        .map(|(id, (name, size, parts))| {
            json!({"fileId": id, "fileName": name, "fileSize": size, "parts": parts})
        })
        .collect();
    json!({
        "packageId": "P1",
        "packageCode": CODE,
        "serverSecret": "server-secret",
        "state": if server.finalized_checksum.is_some() { "PACKAGE_STATE_ACTIVE_COMPLETE" } else { "PACKAGE_STATE_IN_PROGRESS" },
        "rootDirectoryId": "ROOT",
        "files": files,
        "recipients": [{"recipientId": "R1", "email": "bob@example.com", "checkForPublicKeys": false}],
    })
}

#[allow(clippy::too_many_lines)] // a single routing table reads best in one place
fn fake_server() -> (MockTransport, Arc<Mutex<Server>>) {
    let mock = MockTransport::new();
    let state = Arc::new(Mutex::new(Server::default()));
    let s = Arc::clone(&state);
    mock.route(move |req| {
        let mut server = s.lock().unwrap();
        let path = req
            .url
            .strip_prefix(HOST)
            .unwrap_or(&req.url)
            .split('?')
            .next()
            .unwrap()
            .to_owned();

        // Presigned S3 URLs.
        if let Some(rest) = req.url.strip_prefix("https://s3.test/") {
            let (file, part) = rest.split_once('/').unwrap();
            let key = (file.to_owned(), part.parse().unwrap());
            return match req.method {
                Method::Put if server.fail_s3_puts => Some(Ok(HttpResponse {
                    status: 403,
                    headers: vec![],
                    body: b"AccessDenied".to_vec(),
                })),
                Method::Put => {
                    assert!(req.header("ss-api-key").is_none(), "S3 requests must be unsigned");
                    server.segments.insert(key, req.body.clone());
                    Some(Ok(HttpResponse {
                        status: 200,
                        headers: vec![],
                        body: vec![],
                    }))
                }
                _ => Some(Ok(HttpResponse {
                    status: 200,
                    headers: vec![],
                    body: server.segments.get(&key).cloned().unwrap_or_default(),
                })),
            };
        }

        assert!(req.header("ss-request-signature").is_some(), "API requests must be signed: {path}");
        let b = body_json(req);
        match (req.method, path.as_str()) {
            (Method::Put, "/api/v2.0/package/") => ok(json!({
                "packageId": "P1", "packageCode": CODE, "serverSecret": "server-secret"
            })),
            (Method::Get, "/api/v2.0/package/P1/" | "/api/v2.0/package/PkgCode123/") => {
                ok(package_json(&server))
            }
            (Method::Put, "/api/v2.0/package/P1/file/") => {
                let id = format!("F{}", server.files.len() + 1);
                server.files.insert(
                    id.clone(),
                    (
                        b["filename"].as_str().unwrap().to_owned(),
                        b["filesize"].as_u64().unwrap(),
                        b["parts"].as_u64().unwrap(),
                    ),
                );
                ok(json!({"message": id}))
            }
            (Method::Post, p) if p.ends_with("/upload-urls/") => {
                let file = p.split('/').nth(6).unwrap().to_owned();
                let parts = server.files[&file].2;
                let start = b["part"].as_u64().unwrap();
                let urls: Vec<Value> = (start..=parts.min(start + 24))
                    .map(|part| json!({"part": part, "url": format!("https://s3.test/{file}/{part}")}))
                    .collect();
                ok(json!({"uploadUrls": urls}))
            }
            (Method::Post, p) if p.ends_with("/upload-complete/") => ok(json!({"message": "true"})),
            (Method::Post, p) if p.starts_with("/api/v2.0/package/P1/file/F") && p.matches('/').count() == 7 => {
                // Proxy multipart upload of one segment.
                assert!(req.header("content-type").unwrap().starts_with("multipart/form-data"));
                server.proxy_posts += 1;
                ok(json!({"message": "F1"}))
            }
            (Method::Post, p) if p.ends_with("/download-urls/") => {
                let file = p.split('/').nth(6).unwrap().to_owned();
                assert_eq!(b["checksum"].as_str(), server.finalized_checksum.as_deref());
                let (start, end) = (b["startSegment"].as_u64().unwrap(), b["endSegment"].as_u64().unwrap());
                let urls: Vec<Value> = (start..=end)
                    .map(|part| json!({"part": part, "url": format!("https://s3.test/{file}/{part}")}))
                    .collect();
                ok(json!({"downloadUrls": urls}))
            }
            (Method::Put, "/api/v2.0/package/P1/recipient/") => ok(json!({
                "recipientId": "R1", "email": b["email"], "checkForPublicKeys": false
            })),
            (Method::Post, "/api/v2.0/package/P1/recipient/R1/") => {
                if b["countrycode"] == "US" {
                    ok(json!({}))
                } else {
                    ok(json!({"response": "INVALID_INPUT", "message": "unsupported country"}))
                }
            }
            (Method::Put, "/api/v2.0/package/P1/message/") => {
                server.message = b["message"].as_str().map(str::to_owned);
                ok(json!({}))
            }
            (Method::Get, p) if p.starts_with("/api/v2.0/package/P1/message/") => {
                let sent = p.trim_end_matches('/').rsplit('/').next().unwrap();
                assert_eq!(Some(sent), server.finalized_checksum.as_deref());
                ok(json!({"message": server.message.clone().unwrap_or_default()}))
            }
            (Method::Get, "/api/v2.0/package/P1/public-keys/") => ok(json!({"publicKeys": []})),
            (Method::Post, "/api/v2.0/package/P1/finalize/") => {
                server.finalized_checksum = b["checksum"].as_str().map(str::to_owned);
                ok(json!({"message": format!("{HOST}/receive/?thread=P1&packageCode={CODE}")}))
            }
            (Method::Delete, "/api/v2.0/package/P1/") => ok(json!({})),
            _ => None,
        }
    });
    (mock, state)
}

fn client(mock: &MockTransport) -> Client<MockTransport> {
    Client::builder(HOST)
        .api_key("test-key", "test-secret")
        .config(ClientConfig {
            retry: RetryPolicy {
                max_attempts: 2,
                ..RetryPolicy::default()
            },
            ..ClientConfig::default()
        })
        .transport(mock.clone())
        .build()
}

fn payload(size: usize) -> Vec<u8> {
    (0..size)
        .map(|i| u8::try_from((i * 7 + i / 251) % 256).unwrap())
        .collect()
}

#[tokio::test]
async fn send_then_receive_round_trip() {
    let (mock, server) = fake_server();
    let client = client(&mock);
    // Spans 3 S3 segments: 640 KiB + 2.5 MiB + remainder.
    let big = payload(655_360 + 2_621_440 + 12_345);
    let events = Arc::new(Mutex::new(Vec::new()));
    let recorder = Arc::clone(&events);

    let outcome = client
        .send(
            SendRequest::new()
                .source(Arc::new(BytesSource::new("report.bin", big.clone())))
                .source(Arc::new(BytesSource::new("empty.txt", Vec::new())))
                .recipient("bob@example.com")
                .sms("bob@example.com", "5551234567", "US")
                .message("Numbers attached ✓")
                .on_progress(move |e| recorder.lock().unwrap().push(e.clone())),
        )
        .await
        .unwrap();

    assert_eq!(outcome.file_ids.len(), 2);
    assert!(!outcome.needs_approval);
    let url = outcome.link.expose_url();
    assert!(url.starts_with(&format!(
        "{HOST}/receive/?thread=P1&packageCode={CODE}#keyCode="
    )));
    assert_eq!(server.lock().unwrap().segments.len(), 4, "3 + 1 segments");
    // The server only ever saw the checksum, never the keycode.
    let keycode = outcome.handle.keycode().expose().to_owned();
    assert_eq!(
        server.lock().unwrap().finalized_checksum.as_deref(),
        Some(checksum(&Keycode::parse(&keycode).unwrap(), &PackageCode::new(CODE)).as_str())
    );
    for req in mock.requests() {
        assert!(!String::from_utf8_lossy(&req.body).contains(&keycode));
        assert!(!req.url.contains(&keycode));
    }
    let progress_events = events.lock().unwrap().len();
    assert!(progress_events > 6, "got {progress_events} progress events");

    // Receive with the link.
    let link = SecureLink::parse(&url).unwrap();
    let handle = client.open_link(&link).await.unwrap();
    let mut sink = VecSink::new();
    let bytes = client
        .download_file(
            &handle,
            &outcome.file_ids[0],
            &mut sink,
            &DownloadOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(bytes, big.len() as u64);
    assert!(
        sink.as_slice() == big.as_slice(),
        "decrypted payload matches"
    );

    let mut empty = VecSink::new();
    client
        .download_file(
            &handle,
            &outcome.file_ids[1],
            &mut empty,
            &DownloadOptions::default(),
        )
        .await
        .unwrap();
    assert!(empty.as_slice().is_empty());

    let message = client.read_message(&handle).await.unwrap();
    assert_eq!(message.as_deref(), Some("Numbers attached ✓"));
}

#[tokio::test]
async fn s3_failure_falls_back_to_proxy() {
    let (mock, server) = fake_server();
    server.lock().unwrap().fail_s3_puts = true;
    let client = client(&mock);
    let handle = client
        .create_package(&sendsafely_client::CreatePackageOptions::default())
        .await
        .unwrap();
    let fell_back = Arc::new(Mutex::new(false));
    let flag = Arc::clone(&fell_back);
    let options = sendsafely_client::UploadOptions {
        progress: Some(Arc::new(move |e: &TransferEvent| {
            if matches!(e, TransferEvent::FellBackToProxy { .. }) {
                *flag.lock().unwrap() = true;
            }
        })),
        ..Default::default()
    };
    client
        .upload_file(
            &handle,
            &BytesSource::new("a.bin", payload(700_000)),
            &options,
        )
        .await
        .unwrap();
    assert!(*fell_back.lock().unwrap());
    assert_eq!(server.lock().unwrap().proxy_posts, 2);
}

#[tokio::test]
async fn failed_send_cleans_up() {
    let (mock, _server) = fake_server();
    let client = client(&mock);
    // An international number is sent as country OTHER, which the fake
    // server rejects mid-send.
    let err = client
        .send(
            SendRequest::new()
                .source(Arc::new(BytesSource::new("a", b"x".to_vec())))
                .recipient("bob@example.com")
                .sms("bob@example.com", "+44 20 1234", "US"),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err.api_response(),
        Some(sendsafely_models::ApiResponse::InvalidInput)
    ));
    assert!(
        mock.requests()
            .iter()
            .any(|r| r.method == Method::Delete && r.url.ends_with("/api/v2.0/package/P1/")),
        "unfinished package is deleted"
    );

    let invalid = client
        .send(SendRequest::new().recipient("a@b"))
        .await
        .unwrap_err();
    assert!(matches!(invalid, sendsafely_client::Error::InvalidInput(_)));
    let no_recipients = client
        .send(SendRequest::new().message("hi"))
        .await
        .unwrap_err();
    assert!(matches!(
        no_recipients,
        sendsafely_client::Error::InvalidInput(_)
    ));
}
