//! Tokio + reqwest transport.

use std::time::Duration;

use crate::{
    DEFAULT_TIMEOUT, HttpRequest, HttpResponse, Method, Transport, TransportError,
    TransportErrorKind, redact_urls,
};

/// A [`Transport`] backed by `reqwest` on Tokio.
#[derive(Debug, Clone)]
pub struct ReqwestTransport {
    client: reqwest::Client,
}

impl ReqwestTransport {
    /// Create a transport with the default timeout.
    ///
    /// # Errors
    ///
    /// * [`TransportError`] if the TLS backend cannot be initialized
    pub fn new() -> Result<Self, TransportError> {
        Self::with_timeout(DEFAULT_TIMEOUT)
    }

    /// Create a transport with a per-request timeout.
    ///
    /// # Errors
    ///
    /// * [`TransportError`] if the TLS backend cannot be initialized
    pub fn with_timeout(timeout: Duration) -> Result<Self, TransportError> {
        // SendSafely's CDN rejects requests without a User-Agent (HTTP 403).
        let client = reqwest::Client::builder()
            .user_agent(crate::USER_AGENT)
            .timeout(timeout)
            .connect_timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| {
                TransportError::new(TransportErrorKind::Tls, redact_urls(&e.to_string()))
            })?;
        Ok(Self { client })
    }

    /// Wrap an existing, preconfigured `reqwest::Client`.
    #[must_use]
    pub const fn from_client(client: reqwest::Client) -> Self {
        Self { client }
    }
}

fn classify(e: &reqwest::Error) -> TransportErrorKind {
    if e.is_timeout() {
        TransportErrorKind::Timeout
    } else if e.is_connect() {
        TransportErrorKind::Connect
    } else if e.is_builder() {
        TransportErrorKind::Request
    } else if e.is_body() || e.is_request() {
        TransportErrorKind::Io
    } else {
        TransportErrorKind::Other
    }
}

fn map_err(e: &reqwest::Error) -> TransportError {
    // `without_url` keeps presigned query strings out of messages.
    TransportError::new(classify(e), redact_urls(&e.to_string()))
}

impl Transport for ReqwestTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let method = match request.method {
            Method::Get => reqwest::Method::GET,
            Method::Post => reqwest::Method::POST,
            Method::Put => reqwest::Method::PUT,
            Method::Delete => reqwest::Method::DELETE,
        };
        let mut builder = self.client.request(method, &request.url);
        for (name, value) in &request.headers {
            builder = builder.header(name, value);
        }
        if !request.body.is_empty() || matches!(request.method, Method::Put | Method::Post) {
            builder = builder.body(request.body);
        }
        let response = builder
            .send()
            .await
            .map_err(|e| map_err(&e.without_url()))?;
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .filter_map(|(k, v)| Some((k.as_str().to_owned(), v.to_str().ok()?.to_owned())))
            .collect();
        let body = response
            .bytes()
            .await
            .map_err(|e| map_err(&e.without_url()))?
            .to_vec();
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }

    async fn sleep(&self, duration: Duration) {
        tokio::time::sleep(duration).await;
    }
}
