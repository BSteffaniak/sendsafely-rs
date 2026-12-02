//! The [`Client`] and its builder.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use sendsafely_models::DropzoneId;
use sendsafely_protocol::endpoints::dropzone::DropzoneRequest;
use sendsafely_protocol::{
    Credentials, Endpoint, HttpRequest, HttpResponse, Method, RequestContext, build_request,
    format_timestamp,
};
use sendsafely_transport::Transport;
use time::OffsetDateTime;

use crate::oauth::OAuthSession;
use crate::{ClientConfig, Error, Result};

/// Source of the current time (injectable for deterministic tests).
type Clock = dyn Fn() -> OffsetDateTime + Send + Sync;

struct Inner<T> {
    transport: T,
    host: String,
    credentials: Credentials,
    config: ClientConfig,
    clock: Box<Clock>,
    jitter_seed: AtomicU64,
    oauth: Option<Arc<OAuthSession>>,
}

/// An asynchronous SendSafely client.
///
/// Cheap to clone (an `Arc`); clones share the transport and configuration.
pub struct Client<T> {
    inner: Arc<Inner<T>>,
}

impl<T> Clone for Client<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T> fmt::Debug for Client<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("host", &self.inner.host)
            .field("credentials", &self.inner.credentials)
            .field("config", &self.inner.config)
            .finish_non_exhaustive()
    }
}

/// Builds a [`Client`].
pub struct ClientBuilder<T> {
    host: String,
    credentials: Credentials,
    config: ClientConfig,
    transport: T,
    clock: Option<Box<Clock>>,
    oauth: Option<Arc<OAuthSession>>,
}

impl ClientBuilder<()> {
    /// Start building a client for `host` (e.g. `https://acme.sendsafely.com`).
    #[must_use]
    pub fn new(host: impl Into<String>) -> Self {
        Self {
            host: normalize_host(&host.into()),
            credentials: Credentials::Anonymous,
            config: ClientConfig::default(),
            transport: (),
            clock: None,
            oauth: None,
        }
    }
}

impl<T> ClientBuilder<T> {
    /// Authenticate with an API key and secret.
    #[must_use]
    pub fn api_key(mut self, key: impl Into<String>, secret: impl Into<String>) -> Self {
        self.credentials = Credentials::api_key(key, secret);
        self
    }

    /// Authenticate with an OAuth bearer token.
    #[must_use]
    pub fn oauth_token(mut self, token: impl Into<String>) -> Self {
        self.credentials = Credentials::bearer(token);
        self
    }

    /// Authenticate with a self-refreshing OAuth session (browser sign-in).
    #[must_use]
    pub fn oauth(mut self, session: OAuthSession) -> Self {
        self.credentials = Credentials::bearer(String::new());
        self.oauth = Some(Arc::new(session));
        self
    }

    /// Act as an anonymous Dropzone uploader.
    #[must_use]
    pub fn dropzone(mut self, dropzone_id: impl Into<DropzoneId>) -> Self {
        self.credentials = Credentials::Dropzone(dropzone_id.into());
        self
    }

    /// Use explicit credentials.
    #[must_use]
    pub fn credentials(mut self, credentials: Credentials) -> Self {
        self.credentials = credentials;
        self
    }

    /// Replace the whole configuration.
    #[must_use]
    pub fn config(mut self, config: ClientConfig) -> Self {
        self.config = config;
        self
    }

    /// Adjust the configuration in place.
    #[must_use]
    pub fn configure(mut self, f: impl FnOnce(&mut ClientConfig)) -> Self {
        f(&mut self.config);
        self
    }

    /// Override the clock used for request timestamps.
    #[must_use]
    pub fn clock(mut self, clock: impl Fn() -> OffsetDateTime + Send + Sync + 'static) -> Self {
        self.clock = Some(Box::new(clock));
        self
    }

    /// Use the given transport.
    #[must_use]
    pub fn transport<U: Transport>(self, transport: U) -> ClientBuilder<U> {
        ClientBuilder {
            host: self.host,
            credentials: self.credentials,
            config: self.config,
            transport,
            clock: self.clock,
            oauth: self.oauth,
        }
    }
}

impl<T: Transport> ClientBuilder<T> {
    /// Build the client.
    #[must_use]
    pub fn build(self) -> Client<T> {
        Client {
            inner: Arc::new(Inner {
                transport: self.transport,
                host: self.host,
                credentials: self.credentials,
                config: self.config,
                clock: self
                    .clock
                    .unwrap_or_else(|| Box::new(OffsetDateTime::now_utc)),
                jitter_seed: AtomicU64::new(0),
                oauth: self.oauth,
            }),
        }
    }
}

#[cfg(any(feature = "reqwest", feature = "reqwest-native-tls"))]
impl ClientBuilder<()> {
    /// Build a client on the default Tokio/reqwest transport.
    ///
    /// # Errors
    ///
    /// * [`Error::Transport`] if the HTTP client cannot be initialized
    pub fn build_reqwest(self) -> Result<Client<sendsafely_transport::ReqwestTransport>> {
        Ok(self
            .transport(sendsafely_transport::ReqwestTransport::new()?)
            .build())
    }
}

#[cfg(feature = "switchy")]
impl ClientBuilder<()> {
    /// Build a client on the switchy native transport.
    ///
    /// # Errors
    ///
    /// * [`Error::Transport`] if the HTTP client cannot be initialized
    pub fn build_switchy(self) -> Result<Client<sendsafely_transport::SwitchyTransport>> {
        Ok(self
            .transport(sendsafely_transport::SwitchyTransport::new()?)
            .build())
    }
}

fn normalize_host(host: &str) -> String {
    let trimmed = host.trim().trim_end_matches('/');
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_owned()
    } else {
        format!("https://{trimmed}")
    }
}

impl Client<()> {
    /// Start building a client.
    #[must_use]
    pub fn builder(host: impl Into<String>) -> ClientBuilder<()> {
        ClientBuilder::new(host)
    }
}

impl<T: Transport> Client<T> {
    /// The SendSafely host this client talks to.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.inner.host
    }

    /// The client configuration.
    #[must_use]
    pub fn config(&self) -> &ClientConfig {
        &self.inner.config
    }

    /// The credentials in use.
    #[must_use]
    pub fn credentials(&self) -> &Credentials {
        &self.inner.credentials
    }

    /// The underlying transport.
    #[must_use]
    pub fn transport(&self) -> &T {
        &self.inner.transport
    }

    /// Whether the client authenticates with OAuth.
    #[must_use]
    pub fn is_oauth(&self) -> bool {
        self.inner.oauth.is_some() || self.inner.credentials.is_oauth()
    }

    /// The OAuth session, when signed in with OAuth.
    #[must_use]
    pub fn oauth_session(&self) -> Option<&OAuthSession> {
        self.inner.oauth.as_deref()
    }

    /// Gate a trusted-device operation under OAuth. By default it is
    /// attempted (the server decides); `oauth_trusted_device = false`
    /// refuses up front.
    pub(crate) fn require_keycode_access(&self, operation: &'static str) -> Result<()> {
        if self.is_oauth() && !self.inner.config.oauth_trusted_device {
            Err(Error::UnsupportedWithOAuth(operation))
        } else {
            Ok(())
        }
    }

    /// Translate an authorization failure of a trusted-device operation
    /// under OAuth into [`Error::UnsupportedWithOAuth`], so callers can fall
    /// back to API-key credentials.
    pub(crate) fn device_result<O>(&self, operation: &'static str, result: Result<O>) -> Result<O> {
        match result {
            Err(
                Error::OAuthTokenInvalid
                | Error::OAuthInsufficientScope
                | Error::Api {
                    response:
                        sendsafely_models::ApiResponse::Denied
                        | sendsafely_models::ApiResponse::AuthenticationFailed,
                    ..
                },
            ) if self.is_oauth() => Err(Error::UnsupportedWithOAuth(operation)),
            other => other,
        }
    }

    fn next_seed(&self) -> u64 {
        self.inner.jitter_seed.fetch_add(1, Ordering::Relaxed)
    }

    /// Build the signed request for an endpoint (exposed for advanced use
    /// and debugging; the signature covers the current time).
    #[must_use]
    pub fn build_request<E: Endpoint + ?Sized>(&self, endpoint: &E) -> HttpRequest {
        self.build_request_with(endpoint, &self.inner.credentials)
    }

    fn build_request_with<E: Endpoint + ?Sized>(
        &self,
        endpoint: &E,
        credentials: &Credentials,
    ) -> HttpRequest {
        let timestamp = format_timestamp((self.inner.clock)());
        let ctx = RequestContext {
            host: &self.inner.host,
            credentials,
            timestamp: &timestamp,
            client_version: self.inner.config.client_version.as_deref(),
            request_api: self.inner.config.request_api.as_deref(),
        };
        if matches!(self.inner.credentials, Credentials::Dropzone(_)) {
            build_request(&ctx, &DropzoneRequest(EndpointRef(endpoint)))
        } else {
            build_request(&ctx, endpoint)
        }
    }

    /// Execute an endpoint once, without retries.
    ///
    /// # Errors
    ///
    /// * [`Error`] for transport, protocol, and API failures
    pub async fn call_once<E: Endpoint + Sync>(&self, endpoint: &E) -> Result<E::Output> {
        let Some(session) = &self.inner.oauth else {
            return self.send_with(endpoint, &self.inner.credentials).await;
        };
        let token = session.access_token(&self.inner.transport).await?;
        match self
            .send_with(endpoint, &Credentials::bearer(token.as_str()))
            .await
        {
            // The token may have been revoked or expired early: refresh once.
            Err(Error::OAuthTokenInvalid) => {
                let fresh = session
                    .refresh_after_rejection(&self.inner.transport, &token)
                    .await?;
                self.send_with(endpoint, &Credentials::bearer(fresh.as_str()))
                    .await
            }
            other => other,
        }
    }

    async fn send_with<E: Endpoint + Sync>(
        &self,
        endpoint: &E,
        credentials: &Credentials,
    ) -> Result<E::Output> {
        let request = self.build_request_with(endpoint, credentials);
        log::debug!(
            "{} {}",
            request.method,
            request.url.split('?').next().unwrap_or("")
        );
        let response = self.inner.transport.send(request).await?;
        Ok(endpoint.decode(&response)?)
    }

    /// Execute an endpoint, retrying transient failures.
    ///
    /// Requests are re-signed on every attempt. Non-idempotent requests
    /// (`PUT`/`POST`) are retried only when no response was received because
    /// the connection could not be established.
    ///
    /// # Errors
    ///
    /// * [`Error`] for transport, protocol, and API failures
    pub async fn call<E: Endpoint + Sync>(&self, endpoint: &E) -> Result<E::Output> {
        let idempotent = matches!(endpoint.method(), Method::Get | Method::Delete);
        let policy = self.inner.config.retry;
        let mut attempt = 1;
        loop {
            match self.call_once(endpoint).await {
                Ok(out) => return Ok(out),
                Err(e) if attempt < policy.max_attempts && should_retry(&e, idempotent) => {
                    let delay = policy.delay(attempt, self.next_seed());
                    log::debug!("retrying after {delay:?} (attempt {attempt}): {e}");
                    self.inner.transport.sleep(delay).await;
                    attempt += 1;
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Send a raw, unsigned request (presigned URLs) with retries on
    /// 408/429/5xx and transient transport errors.
    pub(crate) async fn raw_with_retry(
        &self,
        method: Method,
        url: &str,
        body: &[u8],
        mut on_retry: impl FnMut(u32, String) + Send,
    ) -> Result<HttpResponse> {
        let policy = self.inner.config.retry;
        let mut attempt = 1;
        loop {
            let request = HttpRequest::raw(method, url, body.to_vec());
            let result = self.inner.transport.send(request).await;
            let retry_reason = match &result {
                Ok(r) if matches!(r.status, 408 | 429 | 500..=599) => {
                    Some(format!("HTTP {}", r.status))
                }
                Err(e) if e.is_retryable() => Some(e.to_string()),
                _ => None,
            };
            match retry_reason {
                Some(reason) if attempt < policy.max_attempts => {
                    on_retry(attempt, reason);
                    self.inner
                        .transport
                        .sleep(policy.delay(attempt, self.next_seed()))
                        .await;
                    attempt += 1;
                }
                _ => return Ok(result?),
            }
        }
    }

    /// Sleep through the transport (runtime-agnostic).
    pub(crate) async fn sleep(&self, duration: std::time::Duration) {
        self.inner.transport.sleep(duration).await;
    }
}

const fn should_retry(error: &Error, idempotent: bool) -> bool {
    match error {
        Error::Transport(e) => {
            e.is_retryable()
                && (idempotent
                    || matches!(e.kind, sendsafely_transport::TransportErrorKind::Connect))
        }
        other => idempotent && other.is_retryable(),
    }
}

/// Lets `DropzoneRequest` wrap an endpoint by reference.
struct EndpointRef<'a, E: ?Sized>(&'a E);

impl<E: Endpoint + ?Sized> Endpoint for EndpointRef<'_, E> {
    type Output = E::Output;

    fn method(&self) -> Method {
        self.0.method()
    }

    fn path(&self) -> String {
        self.0.path()
    }

    fn base(&self) -> sendsafely_protocol::ApiBase {
        self.0.base()
    }

    fn query(&self) -> Vec<(&'static str, String)> {
        self.0.query()
    }

    fn body(&self) -> sendsafely_protocol::RequestBody {
        self.0.body()
    }

    fn decode_envelope(
        &self,
        envelope: sendsafely_protocol::Envelope,
    ) -> std::result::Result<Self::Output, sendsafely_protocol::ProtocolError> {
        self.0.decode_envelope(envelope)
    }

    fn decode(
        &self,
        response: &HttpResponse,
    ) -> std::result::Result<Self::Output, sendsafely_protocol::ProtocolError> {
        self.0.decode(response)
    }
}

#[cfg(test)]
mod tests {
    use sendsafely_protocol::endpoints::config::GetUserInformation;
    use sendsafely_transport::{MockTransport, TransportError, TransportErrorKind};
    use time::macros::datetime;

    use super::*;

    fn client(mock: &MockTransport) -> Client<MockTransport> {
        Client::builder("demo.sendsafely.com/")
            .api_key("key", "secret")
            .clock(|| datetime!(2014-01-14 22:24:00 UTC))
            .transport(mock.clone())
            .build()
    }

    #[tokio::test]
    async fn signs_and_decodes() {
        let mock = MockTransport::new();
        mock.expect_json(
            Method::Get,
            "https://demo.sendsafely.com/api/v2.0/user/",
            r#"{"response":"SUCCESS","email":"me@x.com","firstName":"Me"}"#,
        );
        let user = client(&mock).call(&GetUserInformation).await.unwrap();
        assert_eq!(user.email, "me@x.com");
        let req = &mock.requests()[0];
        assert_eq!(
            req.header("ss-request-signature"),
            Some("ef9e47aedffc9d1818b9038777bb21110df206de1827c62a6a5f84aba8127f5f")
        );
        assert_eq!(
            req.header("ss-request-timestamp"),
            Some("2014-01-14T22:24:00+0000")
        );
    }

    #[tokio::test]
    async fn retries_idempotent_requests() {
        let mock = MockTransport::new();
        mock.push(
            None,
            Err(TransportError::new(TransportErrorKind::Timeout, "slow")),
        );
        mock.push_json(r#"{"response":"SUCCESS","email":"me@x.com"}"#);
        let user = client(&mock).call(&GetUserInformation).await.unwrap();
        assert_eq!(user.email, "me@x.com");
        assert_eq!(mock.sleeps().len(), 1);
    }

    #[tokio::test]
    async fn api_errors_are_not_retried() {
        let mock = MockTransport::new();
        mock.push_json(r#"{"response":"AUTHENTICATION_FAILED","message":"nope"}"#);
        let err = client(&mock).call(&GetUserInformation).await.unwrap_err();
        assert!(matches!(
            err,
            Error::Api {
                response: sendsafely_models::ApiResponse::AuthenticationFailed,
                ..
            }
        ));
        assert_eq!(mock.requests().len(), 1);
    }

    #[test]
    fn host_normalization() {
        assert_eq!(
            normalize_host("acme.sendsafely.com/"),
            "https://acme.sendsafely.com"
        );
        assert_eq!(
            normalize_host("http://localhost:8080"),
            "http://localhost:8080"
        );
    }
}
