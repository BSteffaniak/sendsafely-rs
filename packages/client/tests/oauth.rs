//! OAuth sessions: bearer auth, refresh, rotation, and device fallback.

use std::sync::{Arc, Mutex};

use sendsafely_client::{Client, Error, OAuthSession, SendRequest};
use sendsafely_oauth::{AuthServerMetadata, TokenSet};
use sendsafely_protocol::{HttpRequest, HttpResponse, Method};
use sendsafely_transport::{MockTransport, json_response};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

const HOST: &str = "https://acme.sendsafely.test";

fn tokens(access: &str, refresh: &str, expires_in: i64) -> TokenSet {
    TokenSet {
        access_token: Zeroizing::new(access.to_owned()),
        refresh_token: Some(Zeroizing::new(refresh.to_owned())),
        expires_at: Some(OffsetDateTime::now_utc() + Duration::seconds(expires_in)),
        scope: Some("api:read api:write offline_access".into()),
    }
}

fn bearer(req: &HttpRequest) -> Option<String> {
    req.header("authorization")
        .map(|h| h.trim_start_matches("Bearer ").to_owned())
}

fn ok(body: Value) -> Option<Result<HttpResponse, sendsafely_transport::TransportError>> {
    let mut map = body.as_object().cloned().unwrap_or_default();
    map.entry("response").or_insert(json!("SUCCESS"));
    Some(Ok(json_response(200, &Value::Object(map).to_string())))
}

/// A fake API + token endpoint. Only `valid` access tokens are accepted;
/// refresh rotates `RTn` → `RTn+1` and issues `ATn+1`.
fn server(valid: Arc<Mutex<String>>, device_ops_allowed: bool) -> MockTransport {
    let mock = MockTransport::new();
    let generation = Arc::new(Mutex::new(1u32));
    mock.route(move |req| {
        if req.url.ends_with("/oauth/token") {
            let form: std::collections::BTreeMap<String, String> =
                url_pairs(&req.body);
            let mut g = generation.lock().unwrap();
            assert_eq!(form["grant_type"], "refresh_token");
            assert_eq!(form["refresh_token"], format!("RT{g}"), "always the newest refresh token");
            assert_eq!(form["resource"], HOST);
            *g += 1;
            let access = format!("AT{g}");
            *valid.lock().unwrap() = access.clone();
            return Some(Ok(json_response(
                200,
                &json!({"access_token": access, "refresh_token": format!("RT{g}"), "expires_in": 300, "token_type": "Bearer"}).to_string(),
            )));
        }
        assert!(req.header("ss-request-signature").is_none(), "OAuth requests are not HMAC-signed");
        let token = bearer(req).unwrap_or_default();
        if token != *valid.lock().unwrap() {
            return Some(Ok(HttpResponse {
                status: 401,
                headers: vec![("WWW-Authenticate".into(), "Bearer error=\"invalid_token\"".into())],
                body: Vec::new(),
            }));
        }
        let path = req.url.strip_prefix(HOST).unwrap_or(&req.url).split('?').next().unwrap().to_owned();
        if path.contains("/public-keys/") || path.contains("/link/") || path.starts_with("/api/v2.0/public-key/") {
            if !device_ops_allowed {
                return Some(Ok(HttpResponse {
                    status: 403,
                    headers: vec![("WWW-Authenticate".into(), "Bearer error=\"insufficient_scope\"".into())],
                    body: Vec::new(),
                }));
            }
            return ok(json!({"publicKeys": []}));
        }
        match (req.method, path.as_str()) {
            (Method::Get, "/api/v2.0/user/") => ok(json!({"email": "me@acme.test"})),
            (Method::Put, "/api/v2.0/package/") => ok(json!({"packageId": "P1", "packageCode": "C1", "serverSecret": "S"})),
            (Method::Get, "/api/v2.0/package/P1/") => ok(json!({"packageId": "P1", "packageCode": "C1", "serverSecret": "S", "state": "PACKAGE_STATE_IN_PROGRESS"})),
            (Method::Put, "/api/v2.0/package/P1/recipient/") => ok(json!({"recipientId": "R1", "email": "bob@acme.test", "checkForPublicKeys": false})),
            (Method::Put, "/api/v2.0/package/P1/message/") => ok(json!({})),
            (Method::Post, "/api/v2.0/package/P1/finalize/") => ok(json!({"message": format!("{HOST}/receive/?packageCode=C1")})),
            _ => None,
        }
    });
    mock
}

fn url_pairs(body: &[u8]) -> std::collections::BTreeMap<String, String> {
    String::from_utf8_lossy(body)
        .split('&')
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| {
            let decode = |s: &str| {
                percent_encoding::percent_decode_str(&s.replace('+', " "))
                    .decode_utf8_lossy()
                    .into_owned()
            };
            (decode(k), decode(v))
        })
        .collect()
}

fn client(
    mock: &MockTransport,
    initial: TokenSet,
    saved: Arc<Mutex<Vec<String>>>,
) -> Client<MockTransport> {
    let session = OAuthSession::new(
        AuthServerMetadata::sendsafely(),
        "https://client.example/ssafe.json",
        HOST,
        initial,
    )
    .on_refresh(move |t| {
        saved
            .lock()
            .unwrap()
            .push(t.refresh_token.as_ref().unwrap().to_string())
    });
    Client::builder(HOST)
        .oauth(session)
        .transport(mock.clone())
        .build()
}

#[tokio::test]
async fn rejected_token_refreshes_once_and_retries() {
    // The server already considers AT1 revoked (valid token is AT2 after refresh).
    let valid = Arc::new(Mutex::new("not-yet".to_owned()));
    let mock = server(Arc::clone(&valid), true);
    let saved = Arc::new(Mutex::new(Vec::new()));
    let client = client(&mock, tokens("AT1", "RT1", 3600), Arc::clone(&saved));

    let user = client.user_info().await.unwrap();
    assert_eq!(user.email, "me@acme.test");
    let requests = mock.requests();
    assert_eq!(bearer(&requests[0]).as_deref(), Some("AT1"));
    assert!(requests[1].url.ends_with("/oauth/token"));
    assert_eq!(bearer(&requests[2]).as_deref(), Some("AT2"));
    assert_eq!(
        *saved.lock().unwrap(),
        vec!["RT2"],
        "rotated refresh token is persisted"
    );
}

#[tokio::test]
async fn expiring_token_refreshes_proactively() {
    let valid = Arc::new(Mutex::new("AT1".to_owned()));
    let mock = server(Arc::clone(&valid), true);
    let saved = Arc::new(Mutex::new(Vec::new()));
    let client = client(&mock, tokens("AT1", "RT1", 10), Arc::clone(&saved));
    client.user_info().await.unwrap();
    let requests = mock.requests();
    assert!(
        requests[0].url.ends_with("/oauth/token"),
        "refresh before the API call"
    );
    assert_eq!(bearer(&requests[1]).as_deref(), Some("AT2"));
    client.user_info().await.unwrap();
    assert_eq!(mock.requests().len(), 3, "fresh token is reused");
}

#[tokio::test]
async fn device_ops_are_attempted_and_degrade_gracefully() {
    let valid = Arc::new(Mutex::new("AT1".to_owned()));
    let mock = server(Arc::clone(&valid), false);
    let client = client(
        &mock,
        tokens("AT1", "RT1", 3600),
        Arc::new(Mutex::new(Vec::new())),
    );

    let err = client.register_device("test").await.unwrap_err();
    assert!(matches!(err, Error::UnsupportedWithOAuth(_)), "{err:?}");

    // A full send still works: the keycode sync is refused, the link carries it.
    let outcome = client
        .send(
            SendRequest::new()
                .recipient("bob@acme.test")
                .message("hello over OAuth"),
        )
        .await
        .unwrap();
    assert!(outcome.link.expose_url().contains("#keyCode="));
}

#[tokio::test]
async fn device_ops_work_when_the_server_allows_them() {
    let valid = Arc::new(Mutex::new("AT1".to_owned()));
    let mock = server(Arc::clone(&valid), true);
    let client = client(
        &mock,
        tokens("AT1", "RT1", 3600),
        Arc::new(Mutex::new(Vec::new())),
    );
    let outcome = client
        .send(SendRequest::new().recipient("bob@acme.test").message("hi"))
        .await
        .unwrap();
    assert!(
        mock.requests()
            .iter()
            .any(|r| r.url.ends_with("/package/P1/public-keys/")),
        "keycode sync attempted under OAuth"
    );
    drop(outcome);
}
