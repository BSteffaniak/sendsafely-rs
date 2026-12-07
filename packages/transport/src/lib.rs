#![cfg_attr(feature = "fail-on-warnings", deny(warnings))]
#![warn(clippy::all, clippy::pedantic, clippy::nursery, clippy::cargo)]
#![allow(clippy::multiple_crate_versions)]
#![forbid(unsafe_code)]

//! Pluggable HTTP transports for the SendSafely SDK.
//!
//! The SDK never assumes an async runtime. Everything it needs from the
//! outside world is captured by [`Transport`]: send one request, and sleep
//! (for retry backoff). Implementations:
//!
//! * `ReqwestTransport` (feature `reqwest`): Tokio + reqwest.
//! * `SwitchyTransport` (feature `switchy`): switchy's native HTTP client on
//!   the switchy executor — what bmux-based frontends use.
//! * `MockTransport` (feature `testing`): scripted, in-memory, records
//!   every request.
//!
//! Bodies are fully buffered: the SDK sends and receives one encrypted
//! segment (≤ 10 MiB) per request, so streaming is unnecessary.

use std::future::Future;
use std::time::Duration;

pub use sendsafely_protocol::{HttpRequest, HttpResponse, Method};

#[cfg(feature = "testing")]
mod mock;
#[cfg(any(feature = "reqwest", feature = "reqwest-native-tls"))]
mod reqwest_impl;
#[cfg(feature = "switchy")]
mod switchy_impl;

#[cfg(feature = "testing")]
pub use mock::{MockTransport, Recorded, json as json_response};
#[cfg(any(feature = "reqwest", feature = "reqwest-native-tls"))]
pub use reqwest_impl::ReqwestTransport;
#[cfg(feature = "switchy")]
pub use switchy_impl::SwitchyTransport;

/// `User-Agent` sent by the built-in transports. SendSafely's CDN answers
/// requests without one with HTTP 403.
pub const USER_AGENT: &str = sendsafely_protocol::SDK_VERSION;

/// Default per-request timeout.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);

/// What the SDK needs from an HTTP stack and async runtime.
pub trait Transport: Send + Sync + 'static {
    /// Send one request and buffer the whole response.
    ///
    /// Non-2xx statuses are *not* errors at this layer; only failures to
    /// obtain a response are.
    fn send(
        &self,
        request: HttpRequest,
    ) -> impl Future<Output = Result<HttpResponse, TransportError>> + Send;

    /// Sleep for `duration` (used for retry backoff).
    fn sleep(&self, duration: Duration) -> impl Future<Output = ()> + Send;
}

/// The category of a transport failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TransportErrorKind {
    /// The request timed out.
    Timeout,
    /// The connection could not be established.
    Connect,
    /// TLS negotiation failed.
    Tls,
    /// An I/O error mid-request.
    Io,
    /// The request could not be constructed.
    Request,
    /// Anything else.
    Other,
}

/// A failure to obtain an HTTP response.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{kind:?}: {message}")]
pub struct TransportError {
    /// The failure category.
    pub kind: TransportErrorKind,
    /// A description (never contains request bodies or secrets).
    pub message: String,
}

impl TransportError {
    /// Create an error.
    #[must_use]
    pub fn new(kind: TransportErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    /// Whether retrying might succeed.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(
            self.kind,
            TransportErrorKind::Timeout | TransportErrorKind::Connect | TransportErrorKind::Io
        )
    }
}

/// Strip query strings from URLs in error text (presigned URLs carry credentials).
#[allow(dead_code)] // used by the optional backends
pub(crate) fn redact_urls(message: &str) -> String {
    message
        .split_whitespace()
        .map(|word| {
            if word.contains("://") {
                word.split('?').next().unwrap_or(word).to_owned()
            } else {
                word.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_presigned_queries() {
        assert_eq!(
            redact_urls("error sending https://s3/x?X-Amz-Signature=abc now"),
            "error sending https://s3/x now"
        );
    }
}
