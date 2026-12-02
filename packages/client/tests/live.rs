//! Live tests against a real SendSafely account.
//!
//! Opt-in: set `SENDSAFELY_LIVE=1`, `SENDSAFELY_HOST`, `SENDSAFELY_API_KEY`,
//! and `SENDSAFELY_API_SECRET`, then run
//! `cargo test -p sendsafely_client --features reqwest --test live -- --ignored`.
//!
//! Every test sends only to the account's own address and archives what it
//! creates.

#![cfg(feature = "reqwest")]

use std::sync::Arc;

use sendsafely_client::{BytesSource, Client, DownloadOptions, SendRequest, UploadMode, VecSink};
use sendsafely_transport::ReqwestTransport;

fn live_client() -> Option<Client<ReqwestTransport>> {
    if std::env::var("SENDSAFELY_LIVE").ok().as_deref() != Some("1") {
        eprintln!("skipping: SENDSAFELY_LIVE != 1");
        return None;
    }
    let var = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("{k} must be set"));
    Some(
        Client::builder(var("SENDSAFELY_HOST"))
            .api_key(var("SENDSAFELY_API_KEY"), var("SENDSAFELY_API_SECRET"))
            .configure(|c| c.client_version = Some("sendsafely-rust-live-tests".into()))
            .build_reqwest()
            .expect("client"),
    )
}

fn payload(size: usize) -> Vec<u8> {
    (0..size).map(|i| u8::try_from(i % 253).unwrap()).collect()
}

async fn round_trip(client: &Client<ReqwestTransport>, size: usize) {
    let me = client.verify_credentials().await.expect("credentials");
    let data = payload(size);
    let outcome = client
        .send(
            SendRequest::new()
                .source(Arc::new(BytesSource::new("live-test.bin", data.clone())))
                .recipient(me)
                .message("sendsafely-rust live test")
                .life(1),
        )
        .await
        .expect("send");

    let handle = client.open_link(&outcome.link).await.expect("open link");
    let mut sink = VecSink::new();
    client
        .download_file(
            &handle,
            &outcome.file_ids[0],
            &mut sink,
            &DownloadOptions::default(),
        )
        .await
        .expect("download");
    assert!(
        sink.as_slice() == data.as_slice(),
        "round-tripped bytes match"
    );
    assert_eq!(
        client
            .read_message(&handle)
            .await
            .expect("message")
            .as_deref(),
        Some("sendsafely-rust live test")
    );
    client.delete_package(handle.id()).await.expect("archive");
}

#[tokio::test]
#[ignore = "requires SENDSAFELY_LIVE=1 and credentials"]
async fn live_send_and_receive_s3() {
    let Some(client) = live_client() else { return };
    // Multiple S3 segments.
    round_trip(&client, 3 * 1024 * 1024 + 17).await;
}

#[tokio::test]
#[ignore = "requires SENDSAFELY_LIVE=1 and credentials"]
async fn live_send_and_receive_proxy() {
    let Some(client) = live_client() else { return };
    let host = client.host().to_owned();
    let proxy = Client::builder(host)
        .credentials(client.credentials().clone())
        .configure(|c| c.upload_mode = UploadMode::Proxy)
        .build_reqwest()
        .unwrap();
    round_trip(&proxy, 200_000).await;
}

#[tokio::test]
#[ignore = "requires SENDSAFELY_LIVE=1 and credentials"]
async fn live_trusted_device_recovers_keycode() {
    let Some(client) = live_client() else { return };
    let device = client
        .register_device("sendsafely-rust live test")
        .await
        .expect("register device");
    let me = client.verify_credentials().await.unwrap();
    let outcome = client
        .send(
            SendRequest::new()
                .recipient(me)
                .message("device test")
                .life(1),
        )
        .await
        .expect("send");
    let recovered = client
        .keycode_from_device(outcome.handle.id(), &device.key)
        .await
        .expect("recover keycode");
    assert_eq!(&recovered, outcome.handle.keycode());
    client.delete_package(outcome.handle.id()).await.unwrap();
    client
        .revoke_device(&device.key.public_key_id)
        .await
        .unwrap();
}
