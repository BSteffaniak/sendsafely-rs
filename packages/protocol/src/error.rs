//! Protocol errors.

use sendsafely_models::ApiResponse;

/// An error decoding or interpreting an API response.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProtocolError {
    /// The server returned a non-success `response`.
    #[error("{response}: {message}")]
    Api {
        /// The `response` status.
        response: ApiResponse,
        /// The human-readable `message`.
        message: String,
        /// Additional `errors` entries, when provided.
        errors: Vec<String>,
    },
    /// The HTTP status indicated failure and the body was not a JSON envelope.
    #[error("HTTP {status}: {snippet}")]
    Http {
        /// HTTP status code.
        status: u16,
        /// A short, sanitized prefix of the body.
        snippet: String,
    },
    /// The body was not the expected format (empty, not JSON, wrong shape).
    #[error("unexpected response body (HTTP {status}, {content_type}): {snippet}")]
    UnexpectedBody {
        /// HTTP status code.
        status: u16,
        /// The response content type.
        content_type: String,
        /// A short, sanitized prefix of the body.
        snippet: String,
    },
    /// A JSON payload did not match the expected model.
    #[error("failed to decode {what}: {source}")]
    Decode {
        /// What was being decoded.
        what: &'static str,
        /// The underlying error.
        #[source]
        source: serde_json::Error,
    },
    /// The OAuth token was rejected (HTTP 401).
    #[error("OAuth token is invalid or expired")]
    OAuthTokenInvalid,
    /// The OAuth token lacks a scope this endpoint requires (HTTP 403 with
    /// a `WWW-Authenticate: Bearer error="insufficient_scope"` challenge).
    #[error("OAuth token lacks the required scope")]
    OAuthInsufficientScope,
    /// The OAuth validation service is temporarily unavailable (HTTP 503
    /// with `Retry-After`); the API fails closed.
    #[error("OAuth service temporarily unavailable")]
    OAuthTemporarilyUnavailable {
        /// Seconds to wait, when given.
        retry_after: Option<u64>,
    },
}

impl ProtocolError {
    /// The API `response` status, if this is an API error.
    #[must_use]
    pub const fn api_response(&self) -> Option<&ApiResponse> {
        match self {
            Self::Api { response, .. } => Some(response),
            _ => None,
        }
    }

    /// Whether retrying the request might succeed (transient server state).
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        match self {
            Self::Http { status, .. } | Self::UnexpectedBody { status, .. } => {
                matches!(*status, 408 | 429 | 500..=599)
            }
            Self::Api { response, .. } => matches!(response, ApiResponse::Timeout),
            Self::OAuthTemporarilyUnavailable { .. } => true,
            _ => false,
        }
    }
}

/// A short, printable prefix of a body for error messages.
pub fn snippet(body: &[u8]) -> String {
    const MAX: usize = 200;
    let text = String::from_utf8_lossy(&body[..body.len().min(MAX)]);
    let cleaned: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if body.len() > MAX {
        format!("{}…", cleaned.trim())
    } else {
        cleaned.trim().to_owned()
    }
}
