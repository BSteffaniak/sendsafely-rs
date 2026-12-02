//! Authorization server metadata (RFC 8414).

use sendsafely_protocol::{HttpRequest, Method};
use sendsafely_transport::Transport;
use serde::{Deserialize, Serialize};

use crate::OAuthError;

/// SendSafely's authorization server.
pub const DEFAULT_ISSUER: &str = "https://oauth.sendsafely.com";

/// Discovered authorization server metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthServerMetadata {
    /// Issuer identifier.
    pub issuer: String,
    /// Authorization endpoint.
    pub authorization_endpoint: String,
    /// Token endpoint.
    pub token_endpoint: String,
    /// Revocation endpoint.
    #[serde(default)]
    pub revocation_endpoint: Option<String>,
    /// Supported PKCE methods.
    #[serde(default)]
    pub code_challenge_methods_supported: Vec<String>,
    /// Supported grant types.
    #[serde(default)]
    pub grant_types_supported: Vec<String>,
    /// Supported scopes.
    #[serde(default)]
    pub scopes_supported: Vec<String>,
    /// Whether the server returns `iss` on the redirect (RFC 9207).
    #[serde(default)]
    pub authorization_response_iss_parameter_supported: bool,
    /// Whether HTTPS-URL client IDs (metadata documents) are accepted.
    #[serde(default)]
    pub client_id_metadata_document_supported: bool,
}

impl AuthServerMetadata {
    /// SendSafely's published metadata, for offline use or when discovery is blocked.
    #[must_use]
    pub fn sendsafely() -> Self {
        Self {
            issuer: DEFAULT_ISSUER.to_owned(),
            authorization_endpoint: format!("{DEFAULT_ISSUER}/oauth/authorize"),
            token_endpoint: format!("{DEFAULT_ISSUER}/oauth/token"),
            revocation_endpoint: Some(format!("{DEFAULT_ISSUER}/oauth/revoke")),
            code_challenge_methods_supported: vec!["S256".into()],
            grant_types_supported: vec!["authorization_code".into(), "refresh_token".into()],
            scopes_supported: vec![
                "offline_access".into(),
                "api:read".into(),
                "api:write".into(),
            ],
            authorization_response_iss_parameter_supported: true,
            client_id_metadata_document_supported: true,
        }
    }

    /// Fail unless PKCE S256 and the authorization-code grant are supported.
    ///
    /// # Errors
    ///
    /// * [`OAuthError::Unsupported`] naming the missing capability
    pub fn ensure_native_app_support(&self) -> Result<(), OAuthError> {
        if !self
            .code_challenge_methods_supported
            .iter()
            .any(|m| m == "S256")
        {
            return Err(OAuthError::Unsupported("PKCE S256"));
        }
        if !self.grant_types_supported.is_empty()
            && !self
                .grant_types_supported
                .iter()
                .any(|g| g == "authorization_code")
        {
            return Err(OAuthError::Unsupported("the authorization-code grant"));
        }
        Ok(())
    }
}

/// Fetch `{issuer}/.well-known/oauth-authorization-server`.
///
/// # Errors
///
/// * [`OAuthError::Transport`] / [`OAuthError::Unexpected`] on failure
/// * [`OAuthError::Unsupported`] if the issuer does not match
pub async fn discover<T: Transport>(
    transport: &T,
    issuer: &str,
) -> Result<AuthServerMetadata, OAuthError> {
    let issuer = issuer.trim_end_matches('/');
    let url = format!("{issuer}/.well-known/oauth-authorization-server");
    let mut request = HttpRequest::raw(Method::Get, url, Vec::new());
    request
        .headers
        .push(("Accept".into(), "application/json".into()));
    let response = transport.send(request).await?;
    if !response.is_success() {
        return Err(OAuthError::Unexpected {
            status: response.status,
            detail: "discovery failed".into(),
        });
    }
    let meta: AuthServerMetadata =
        serde_json::from_slice(&response.body).map_err(|e| OAuthError::Unexpected {
            status: response.status,
            detail: e.to_string(),
        })?;
    if meta.issuer.trim_end_matches('/') != issuer {
        return Err(OAuthError::Unsupported("a matching issuer identifier"));
    }
    Ok(meta)
}

#[cfg(test)]
mod tests {
    use sendsafely_transport::MockTransport;

    use super::*;

    /// The live document captured from oauth.sendsafely.com on 2026-12-02.
    const LIVE: &str = r#"{"authorization_endpoint":"https://oauth.sendsafely.com/oauth/authorize","code_challenge_methods_supported":["S256"],"grant_types_supported":["authorization_code","refresh_token","urn:ietf:params:oauth:grant-type:token-exchange"],"issuer":"https://oauth.sendsafely.com","jwks_uri":"https://oauth.sendsafely.com/.well-known/jwks.json","authorization_response_iss_parameter_supported":true,"response_modes_supported":["query"],"response_types_supported":["code"],"scopes_supported":["offline_access","api:read","api:write"],"token_endpoint_auth_methods_supported":["none","client_secret_post"],"token_endpoint":"https://oauth.sendsafely.com/oauth/token","introspection_endpoint":"https://oauth.sendsafely.com/oauth/introspect","revocation_endpoint":"https://oauth.sendsafely.com/oauth/revoke","introspection_endpoint_auth_methods_supported":["client_secret_post"],"client_id_metadata_document_supported":true}"#;

    #[tokio::test]
    async fn discovers_live_document() {
        let mock = MockTransport::new();
        mock.expect_json(
            Method::Get,
            "https://oauth.sendsafely.com/.well-known/oauth-authorization-server",
            LIVE,
        );
        let meta = discover(&mock, DEFAULT_ISSUER).await.unwrap();
        meta.ensure_native_app_support().unwrap();
        assert!(meta.client_id_metadata_document_supported);
        assert_eq!(
            meta.token_endpoint,
            AuthServerMetadata::sendsafely().token_endpoint
        );
        assert_eq!(
            meta.revocation_endpoint,
            AuthServerMetadata::sendsafely().revocation_endpoint
        );
    }

    #[tokio::test]
    async fn rejects_issuer_mismatch() {
        let mock = MockTransport::new();
        mock.push_json(&LIVE.replace(
            "\"issuer\":\"https://oauth.sendsafely.com\"",
            "\"issuer\":\"https://evil.example\"",
        ));
        assert!(discover(&mock, DEFAULT_ISSUER).await.is_err());
    }
}
