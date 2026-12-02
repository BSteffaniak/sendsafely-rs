//! Token endpoint: code exchange, refresh, revocation.

use std::fmt;

use sendsafely_protocol::{HttpRequest, Method};
use sendsafely_transport::Transport;
use serde::Deserialize;
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

use crate::{AuthServerMetadata, AuthorizationRequest, OAuthError};

/// Access and refresh tokens.
#[derive(Clone, PartialEq, Eq)]
pub struct TokenSet {
    /// The bearer access token.
    pub access_token: Zeroizing<String>,
    /// The refresh token (rotates on every refresh).
    pub refresh_token: Option<Zeroizing<String>>,
    /// When the access token expires.
    pub expires_at: Option<OffsetDateTime>,
    /// Granted scopes.
    pub scope: Option<String>,
}

impl TokenSet {
    /// Whether the access token expires within `margin`.
    #[must_use]
    pub fn expires_within(&self, margin: Duration, now: OffsetDateTime) -> bool {
        self.expires_at.is_some_and(|at| at - margin <= now)
    }

    /// Whether a scope was granted (unknown scope lists count as granted).
    #[must_use]
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scope
            .as_deref()
            .is_none_or(|s| s.split_whitespace().any(|g| g == scope))
    }
}

impl fmt::Debug for TokenSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenSet")
            .field("access_token", &"<redacted>")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .field("expires_at", &self.expires_at)
            .field("scope", &self.scope)
            .finish()
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    token_type: Option<String>,
    #[serde(default)]
    expires_in: Option<i64>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    scope: Option<String>,
}

#[derive(Deserialize)]
struct ErrorResponse {
    error: String,
    #[serde(default)]
    error_description: Option<String>,
}

fn form(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        s.append_pair(k, v);
    }
    s.finish().into_bytes()
}

async fn post_token<T: Transport>(
    transport: &T,
    endpoint: &str,
    pairs: &[(&str, &str)],
    previous_refresh: Option<&Zeroizing<String>>,
) -> Result<TokenSet, OAuthError> {
    let mut request = HttpRequest::raw(Method::Post, endpoint, form(pairs));
    request.headers.push((
        "Content-Type".into(),
        "application/x-www-form-urlencoded".into(),
    ));
    request
        .headers
        .push(("Accept".into(), "application/json".into()));
    let response = transport.send(request).await?;
    if !response.is_success() {
        if let Ok(err) = serde_json::from_slice::<ErrorResponse>(&response.body) {
            return Err(OAuthError::Server {
                error: err.error,
                description: err.error_description,
            });
        }
        return Err(OAuthError::Unexpected {
            status: response.status,
            detail: "token endpoint error".into(),
        });
    }
    let token: TokenResponse =
        serde_json::from_slice(&response.body).map_err(|e| OAuthError::Unexpected {
            status: response.status,
            detail: e.to_string(),
        })?;
    if let Some(kind) = &token.token_type
        && !kind.eq_ignore_ascii_case("bearer")
    {
        return Err(OAuthError::Unsupported("non-bearer token types"));
    }
    Ok(TokenSet {
        access_token: Zeroizing::new(token.access_token),
        refresh_token: token
            .refresh_token
            .map(Zeroizing::new)
            .or_else(|| previous_refresh.cloned()),
        expires_at: token
            .expires_in
            .map(|secs| OffsetDateTime::now_utc() + Duration::seconds(secs)),
        scope: token.scope,
    })
}

/// Exchange an authorization code for tokens.
///
/// # Errors
///
/// * [`OAuthError::Server`] e.g. `invalid_grant` for a stale code
pub async fn exchange_code<T: Transport>(
    transport: &T,
    request: &AuthorizationRequest,
    code: &str,
) -> Result<TokenSet, OAuthError> {
    post_token(
        transport,
        &request.metadata.token_endpoint,
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &request.redirect_uri),
            ("client_id", &request.client_id),
            ("code_verifier", request.pkce.verifier()),
            ("resource", &request.resource),
        ],
        None,
    )
    .await
}

/// Refresh tokens. The returned set carries the *new* refresh token — persist
/// it immediately; the old one is now invalid (and reusing it revokes the
/// family).
///
/// # Errors
///
/// * [`OAuthError::Server`] with `invalid_grant` when the session ended
///   (see [`OAuthError::needs_reauthentication`])
pub async fn refresh<T: Transport>(
    transport: &T,
    metadata: &AuthServerMetadata,
    client_id: &str,
    refresh_token: &Zeroizing<String>,
    resource: &str,
) -> Result<TokenSet, OAuthError> {
    post_token(
        transport,
        &metadata.token_endpoint,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", client_id),
            ("resource", resource.trim_end_matches('/')),
        ],
        Some(refresh_token),
    )
    .await
}

/// Revoke a token (sign out). Revoking a refresh token ends the session.
///
/// # Errors
///
/// * [`OAuthError::Unsupported`] if the server has no revocation endpoint
/// * [`OAuthError::Transport`] on network failure
pub async fn revoke<T: Transport>(
    transport: &T,
    metadata: &AuthServerMetadata,
    client_id: &str,
    token: &str,
) -> Result<(), OAuthError> {
    let endpoint = metadata
        .revocation_endpoint
        .as_deref()
        .ok_or(OAuthError::Unsupported("token revocation"))?;
    let mut request = HttpRequest::raw(
        Method::Post,
        endpoint,
        form(&[("token", token), ("client_id", client_id)]),
    );
    request.headers.push((
        "Content-Type".into(),
        "application/x-www-form-urlencoded".into(),
    ));
    let response = transport.send(request).await?;
    // RFC 7009: 200 even for unknown tokens.
    if response.is_success() {
        Ok(())
    } else {
        Err(OAuthError::Unexpected {
            status: response.status,
            detail: "revocation failed".into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use sendsafely_transport::{MockTransport, json_response};

    use super::*;
    use crate::{AuthorizationRequest, DEFAULT_CLIENT_ID, DEFAULT_SCOPES};

    fn body_pairs(req: &HttpRequest) -> std::collections::BTreeMap<String, String> {
        url::form_urlencoded::parse(&req.body)
            .into_owned()
            .collect()
    }

    #[tokio::test]
    async fn code_exchange_sends_verifier_and_resource() {
        let mock = MockTransport::new();
        mock.expect_json(
            Method::Post,
            "/oauth/token",
            r#"{"access_token":"AT","token_type":"Bearer","expires_in":300,"refresh_token":"RT","scope":"api:read api:write offline_access"}"#,
        );
        let req = AuthorizationRequest::new(
            AuthServerMetadata::sendsafely(),
            DEFAULT_CLIENT_ID,
            "http://127.0.0.1:5000/callback",
            "https://acme.sendsafely.com",
            DEFAULT_SCOPES,
        );
        let tokens = exchange_code(&mock, &req, "CODE").await.unwrap();
        assert_eq!(tokens.access_token.as_str(), "AT");
        assert!(tokens.has_scope("api:write"));
        assert!(!tokens.expires_within(Duration::seconds(60), OffsetDateTime::now_utc()));
        let sent = body_pairs(&mock.requests()[0]);
        assert_eq!(sent["grant_type"], "authorization_code");
        assert_eq!(sent["code_verifier"], req.pkce.verifier());
        assert_eq!(sent["resource"], "https://acme.sendsafely.com");
        assert_eq!(sent["client_id"], DEFAULT_CLIENT_ID);
        assert!(!format!("{tokens:?}").contains("AT\""));
    }

    #[tokio::test]
    async fn refresh_rotates_and_reports_invalid_grant() {
        let mock = MockTransport::new();
        mock.push_json(r#"{"access_token":"AT2","refresh_token":"RT2","expires_in":300}"#);
        let meta = AuthServerMetadata::sendsafely();
        let old = Zeroizing::new("RT1".to_owned());
        let t = refresh(
            &mock,
            &meta,
            DEFAULT_CLIENT_ID,
            &old,
            "https://acme.sendsafely.com/",
        )
        .await
        .unwrap();
        assert_eq!(t.refresh_token.unwrap().as_str(), "RT2");
        assert_eq!(
            body_pairs(&mock.requests()[0])["resource"],
            "https://acme.sendsafely.com"
        );

        mock.push(
            None,
            Ok(json_response(
                400,
                r#"{"error":"invalid_grant","error_description":"refresh token reused"}"#,
            )),
        );
        let err = refresh(&mock, &meta, DEFAULT_CLIENT_ID, &old, "https://h")
            .await
            .unwrap_err();
        assert!(err.needs_reauthentication());
        assert!(err.to_string().contains("refresh token reused"));
    }

    #[tokio::test]
    async fn refresh_keeps_old_token_when_not_rotated() {
        let mock = MockTransport::new();
        mock.push_json(r#"{"access_token":"AT2"}"#);
        let old = Zeroizing::new("RT1".to_owned());
        let t = refresh(
            &mock,
            &AuthServerMetadata::sendsafely(),
            "c",
            &old,
            "https://h",
        )
        .await
        .unwrap();
        assert_eq!(t.refresh_token.unwrap().as_str(), "RT1");
    }
}
