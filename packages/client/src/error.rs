//! The SDK error type.

use sendsafely_crypto::CryptoError;
use sendsafely_models::ApiResponse;
use sendsafely_protocol::ProtocolError;
use sendsafely_transport::TransportError;

/// An error from a SendSafely operation.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The server rejected the request.
    #[error("SendSafely API error ({response}): {message}")]
    Api {
        /// The `response` status.
        response: ApiResponse,
        /// The server's message.
        message: String,
        /// Additional error details.
        errors: Vec<String>,
    },
    /// The package requires a password.
    #[error("this package requires a password")]
    PasswordRequired,
    /// The OAuth token was rejected (and could not be refreshed).
    #[error("OAuth token is invalid or expired")]
    OAuthTokenInvalid,
    /// The OAuth token lacks a required scope.
    #[error("OAuth token lacks the required scope")]
    OAuthInsufficientScope,
    /// The OAuth service is temporarily unavailable.
    #[error("OAuth service temporarily unavailable")]
    OAuthTemporarilyUnavailable {
        /// Seconds to wait, when given.
        retry_after: Option<u64>,
    },
    /// Signing in or refreshing the OAuth session failed.
    #[error("OAuth error: {0}")]
    OAuth(#[from] sendsafely_oauth::OAuthError),
    /// The operation needs trusted-device/keycode access, which OAuth
    /// credentials do not have.
    #[error("{0} is not available with OAuth credentials")]
    UnsupportedWithOAuth(&'static str),
    /// No HTTP response could be obtained.
    #[error("transport error: {0}")]
    Transport(#[from] TransportError),
    /// The response could not be understood.
    #[error("protocol error: {0}")]
    Protocol(ProtocolError),
    /// A cryptographic operation failed.
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    /// Local I/O failed (reading an upload or writing a download).
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Invalid arguments.
    #[error("invalid input: {0}")]
    InvalidInput(String),
    /// Something expected was not found (file, key, package).
    #[error("not found: {0}")]
    NotFound(String),
}

impl Error {
    /// The API status, if this is an API error.
    #[must_use]
    pub const fn api_response(&self) -> Option<&ApiResponse> {
        match self {
            Self::Api { response, .. } => Some(response),
            _ => None,
        }
    }

    /// Whether retrying might help.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        match self {
            Self::Transport(e) => e.is_retryable(),
            Self::Protocol(e) => e.is_retryable(),
            Self::Api { response, .. } => matches!(response, ApiResponse::Timeout),
            Self::OAuthTemporarilyUnavailable { .. } => true,
            _ => false,
        }
    }

    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Self::InvalidInput(message.into())
    }
}

impl From<ProtocolError> for Error {
    fn from(e: ProtocolError) -> Self {
        match e {
            ProtocolError::Api {
                response: ApiResponse::PasswordRequired,
                ..
            } => Self::PasswordRequired,
            ProtocolError::Api {
                response,
                message,
                errors,
            } => Self::Api {
                response,
                message,
                errors,
            },
            ProtocolError::OAuthTokenInvalid => Self::OAuthTokenInvalid,
            ProtocolError::OAuthInsufficientScope => Self::OAuthInsufficientScope,
            ProtocolError::OAuthTemporarilyUnavailable { retry_after } => {
                Self::OAuthTemporarilyUnavailable { retry_after }
            }
            other => Self::Protocol(other),
        }
    }
}
