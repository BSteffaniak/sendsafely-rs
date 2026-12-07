//! OAuth errors.

use sendsafely_transport::TransportError;

/// An OAuth failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum OAuthError {
    /// No HTTP response could be obtained.
    #[error("transport error: {0}")]
    Transport(#[from] TransportError),
    /// The server returned an OAuth error (`error` / `error_description`).
    #[error("{error}{}", .description.as_deref().map(|d| format!(": {d}")).unwrap_or_default())]
    Server {
        /// The OAuth error code (e.g. `invalid_grant`).
        error: String,
        /// The human-readable description.
        description: Option<String>,
    },
    /// The authorization was denied in the browser.
    #[error("sign-in was cancelled or denied ({0})")]
    Denied(String),
    /// The redirect did not match the request (state, issuer, or missing code).
    #[error("invalid redirect: {0}")]
    InvalidRedirect(&'static str),
    /// An unexpected response body.
    #[error("unexpected response (HTTP {status}): {detail}")]
    Unexpected {
        /// HTTP status.
        status: u16,
        /// What was wrong.
        detail: String,
    },
    /// The server does not support something this client needs.
    #[error("authorization server does not support {0}")]
    Unsupported(&'static str),
    /// Local I/O failed (loopback listener).
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Timed out waiting for the browser.
    #[error("timed out waiting for the browser sign-in")]
    Timeout,
}

impl OAuthError {
    /// Whether the authorization server does not recognize this client
    /// (browser sign-in is unavailable for it; use another method).
    #[must_use]
    pub fn is_client_rejected(&self) -> bool {
        matches!(self, Self::Server { error, .. } if error == "invalid_client" || error == "unauthorized_client")
    }

    /// Whether the refresh token is no longer usable (re-authenticate).
    #[must_use]
    pub fn needs_reauthentication(&self) -> bool {
        matches!(self, Self::Server { error, .. } if error == "invalid_grant" || error == "invalid_client")
    }
}
