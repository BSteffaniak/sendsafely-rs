//! Request credentials.

use std::fmt;

use sendsafely_models::DropzoneId;
use zeroize::Zeroizing;

/// How requests are authenticated.
#[derive(Clone)]
#[non_exhaustive]
pub enum Credentials {
    /// API key + secret; every request is HMAC-signed.
    ApiKey {
        /// The API key (sent in `ss-api-key`).
        key: String,
        /// The API secret (never sent; used to sign).
        secret: Zeroizing<String>,
    },
    /// OAuth bearer token (`Authorization: Bearer …`). Trusted-device and
    /// keycode operations are unavailable with OAuth.
    Bearer(Zeroizing<String>),
    /// Anonymous Dropzone uploads: the Dropzone ID is sent as `ss-api-key`
    /// with no signature.
    Dropzone(DropzoneId),
    /// No authentication (API key generation).
    Anonymous,
}

impl Credentials {
    /// API key credentials.
    #[must_use]
    pub fn api_key(key: impl Into<String>, secret: impl Into<String>) -> Self {
        Self::ApiKey {
            key: key.into(),
            secret: Zeroizing::new(secret.into()),
        }
    }

    /// OAuth bearer credentials.
    #[must_use]
    pub fn bearer(token: impl Into<String>) -> Self {
        Self::Bearer(Zeroizing::new(token.into()))
    }

    /// Whether these are OAuth credentials.
    #[must_use]
    pub const fn is_oauth(&self) -> bool {
        matches!(self, Self::Bearer(_))
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ApiKey { key, .. } => {
                let shown: String = key.chars().take(4).collect();
                write!(f, "Credentials::ApiKey({shown}…, secret: <redacted>)")
            }
            Self::Bearer(_) => f.write_str("Credentials::Bearer(<redacted>)"),
            Self::Dropzone(id) => write!(f, "Credentials::Dropzone({id})"),
            Self::Anonymous => f.write_str("Credentials::Anonymous"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_secrets() {
        let c = Credentials::api_key("ABCDEFGH", "topsecret");
        let s = format!("{c:?}");
        assert!(!s.contains("topsecret"));
        assert!(!s.contains("EFGH"));
        assert!(!format!("{:?}", Credentials::bearer("tok123")).contains("tok123"));
    }
}
