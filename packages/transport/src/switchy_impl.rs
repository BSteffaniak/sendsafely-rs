//! switchy native transport (runs on the switchy executor used by bmux).

use std::time::Duration;

use switchy_http::native::Client;

use crate::{
    DEFAULT_TIMEOUT, HttpRequest, HttpResponse, Transport, TransportError, TransportErrorKind,
    redact_urls,
};

/// Maximum response body buffered (one encrypted segment plus overhead).
const MAX_BODY: u64 = 64 * 1024 * 1024;

/// A [`Transport`] backed by `switchy_http`'s native HTTP/1.1 client.
#[derive(Debug, Clone)]
pub struct SwitchyTransport {
    client: Client,
}

impl SwitchyTransport {
    /// Create a transport with the default timeout.
    ///
    /// # Errors
    ///
    /// * [`TransportError`] if the client (TLS configuration) cannot be built
    pub fn new() -> Result<Self, TransportError> {
        Self::with_timeout(DEFAULT_TIMEOUT)
    }

    /// Create a transport with a per-request timeout.
    ///
    /// # Errors
    ///
    /// * [`TransportError`] if the client (TLS configuration) cannot be built
    pub fn with_timeout(timeout: Duration) -> Result<Self, TransportError> {
        // SendSafely's CDN rejects requests without a User-Agent (HTTP 403).
        let client = Client::builder()
            .user_agent(crate::USER_AGENT)
            .timeout(timeout)
            .connect_timeout(Duration::from_secs(30))
            .redirect_limit(5)
            .build()
            .map_err(|e| map_err(&e))?;
        Ok(Self { client })
    }
}

fn map_err(e: &switchy_http::native::Error) -> TransportError {
    let kind = if e.is_timeout() {
        TransportErrorKind::Timeout
    } else {
        let text = e.to_string().to_ascii_lowercase();
        if text.contains("tls") || text.contains("certificate") {
            TransportErrorKind::Tls
        } else if text.contains("connect") || text.contains("dns") || text.contains("resolve") {
            TransportErrorKind::Connect
        } else {
            TransportErrorKind::Io
        }
    };
    TransportError::new(kind, redact_urls(&e.to_string()))
}

impl Transport for SwitchyTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let mut builder = self.client.request(request.method.as_str(), &request.url);
        for (name, value) in &request.headers {
            builder = builder.header(name, value);
        }
        builder = builder.body(request.body);
        let response = builder.send().await.map_err(|e| map_err(&e))?;
        let status = response.status();
        // switchy's `Headers` cannot be iterated, so copy every header the
        // SDK reads. OAuth challenges arrive in `www-authenticate` /
        // `retry-after`; dropping them would hide expired-token signals.
        let headers = [
            "content-type",
            "content-length",
            "location",
            "www-authenticate",
            "retry-after",
        ]
        .iter()
        .filter_map(|name| {
            response
                .headers()
                .get(name)
                .map(|v| ((*name).to_owned(), v.to_owned()))
        })
        .collect();
        let body = response
            .bytes_limited(MAX_BODY)
            .await
            .map_err(|e| map_err(&e))?;
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }

    async fn sleep(&self, duration: Duration) {
        switchy_async::time::sleep(duration).await;
    }
}
