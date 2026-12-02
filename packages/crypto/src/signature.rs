//! API request signatures.

use hmac::{Hmac, Mac};
use sha2::Sha256;

/// Compute the `ss-request-signature` header value.
///
/// `hex(HMAC-SHA256(key = apiSecret, msg = apiKey + path + timestamp + body))`
/// in lowercase, where `path` is the full request path including
/// `/api/v2.0` (no query string, trailing slash exactly as requested) and
/// `body` is the exact JSON sent, or empty.
#[must_use]
pub fn sign_request(
    api_key: &str,
    api_secret: &str,
    path: &str,
    timestamp: &str,
    body: &str,
) -> String {
    // HMAC accepts keys of any length; `new_from_slice` cannot fail for it.
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(api_secret.as_bytes()) else {
        unreachable!("HMAC-SHA256 accepts keys of any length")
    };
    mac.update(api_key.as_bytes());
    mac.update(path.as_bytes());
    mac.update(timestamp.as_bytes());
    mac.update(body.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors() {
        // Cross-checked with Python's hmac.new(secret, key+path+ts+body, sha256).
        assert_eq!(
            sign_request(
                "key",
                "secret",
                "/api/v2.0/package/",
                "2014-01-14T22:24:00+0000",
                r#"{"vdr":false}"#
            ),
            "b1eca3f2e2144bbb993fb0f671b6b6580a69922afb70e84edef4b411d1919219"
        );
        assert_eq!(
            sign_request(
                "key",
                "secret",
                "/api/v2.0/user/",
                "2014-01-14T22:24:00+0000",
                ""
            ),
            "ef9e47aedffc9d1818b9038777bb21110df206de1827c62a6a5f84aba8127f5f"
        );
    }
}
