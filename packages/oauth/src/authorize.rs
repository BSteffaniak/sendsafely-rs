//! The authorization request and its redirect.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngCore as _;
use url::Url;

use crate::{AuthServerMetadata, OAuthError, Pkce};

/// Query parameters received on the redirect URI.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RedirectParams {
    /// `code`.
    pub code: Option<String>,
    /// `state`.
    pub state: Option<String>,
    /// `iss` (RFC 9207).
    pub iss: Option<String>,
    /// `error`.
    pub error: Option<String>,
    /// `error_description`.
    pub error_description: Option<String>,
}

impl RedirectParams {
    /// Parse from a full redirect URL or just its query string.
    #[must_use]
    pub fn parse(input: &str) -> Self {
        let input = input.trim();
        let query = Url::parse(input).map_or_else(
            |_| input.trim_start_matches('?').to_owned(),
            |url| url.query().unwrap_or_default().to_owned(),
        );
        let mut out = Self::default();
        for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
            let v = Some(v.into_owned());
            match k.as_ref() {
                "code" => out.code = v,
                "state" => out.state = v,
                "iss" => out.iss = v,
                "error" => out.error = v,
                "error_description" => out.error_description = v,
                _ => {}
            }
        }
        out
    }
}

/// One in-flight browser sign-in.
#[derive(Debug, Clone)]
pub struct AuthorizationRequest {
    /// Server metadata.
    pub metadata: AuthServerMetadata,
    /// The client ID (a metadata-document URL for native apps).
    pub client_id: String,
    /// The redirect URI the browser returns to.
    pub redirect_uri: String,
    /// Requested scopes.
    pub scopes: Vec<String>,
    /// Resource indicator: the SendSafely host the token is for.
    pub resource: String,
    /// PKCE pair.
    pub pkce: Pkce,
    /// CSRF state.
    pub state: String,
}

impl AuthorizationRequest {
    /// Start a sign-in for `resource` (the SendSafely host, e.g.
    /// `https://acme.sendsafely.com`).
    #[must_use]
    pub fn new(
        metadata: AuthServerMetadata,
        client_id: impl Into<String>,
        redirect_uri: impl Into<String>,
        resource: impl Into<String>,
        scopes: &[&str],
    ) -> Self {
        let mut state = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut state);
        Self {
            metadata,
            client_id: client_id.into(),
            redirect_uri: redirect_uri.into(),
            scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
            resource: resource.into().trim_end_matches('/').to_owned(),
            pkce: Pkce::generate(),
            state: URL_SAFE_NO_PAD.encode(state),
        }
    }

    /// The URL to open in the browser.
    #[must_use]
    pub fn url(&self) -> String {
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        query
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.client_id)
            .append_pair("redirect_uri", &self.redirect_uri)
            .append_pair("scope", &self.scopes.join(" "))
            .append_pair("state", &self.state)
            .append_pair("code_challenge", self.pkce.challenge())
            .append_pair("code_challenge_method", "S256")
            .append_pair("resource", &self.resource);
        let endpoint = &self.metadata.authorization_endpoint;
        let separator = if endpoint.contains('?') { '&' } else { '?' };
        format!("{endpoint}{separator}{}", query.finish())
    }

    /// Validate the redirect and return the authorization code.
    ///
    /// # Errors
    ///
    /// * [`OAuthError::Denied`] if the user denied access
    /// * [`OAuthError::InvalidRedirect`] on a state or issuer mismatch, or a missing code
    pub fn parse_redirect(&self, params: &RedirectParams) -> Result<String, OAuthError> {
        if let Some(error) = &params.error {
            return Err(OAuthError::Denied(
                params
                    .error_description
                    .clone()
                    .unwrap_or_else(|| error.clone()),
            ));
        }
        if params.state.as_deref() != Some(self.state.as_str()) {
            return Err(OAuthError::InvalidRedirect("state mismatch"));
        }
        if self.metadata.authorization_response_iss_parameter_supported {
            match &params.iss {
                Some(iss)
                    if iss.trim_end_matches('/') == self.metadata.issuer.trim_end_matches('/') => {}
                _ => {
                    return Err(OAuthError::InvalidRedirect(
                        "issuer mismatch (mix-up protection)",
                    ));
                }
            }
        }
        params
            .code
            .clone()
            .filter(|c| !c.is_empty())
            .ok_or(OAuthError::InvalidRedirect("missing code"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> AuthorizationRequest {
        AuthorizationRequest::new(
            AuthServerMetadata::sendsafely(),
            crate::DEFAULT_CLIENT_ID,
            "http://127.0.0.1:49152/callback",
            "https://acme.sendsafely.com/",
            crate::DEFAULT_SCOPES,
        )
    }

    #[test]
    fn url_carries_pkce_resource_and_state() {
        let r = request();
        let url = Url::parse(&r.url()).unwrap();
        let q: std::collections::BTreeMap<String, String> =
            url.query_pairs().into_owned().collect();
        assert_eq!(q["response_type"], "code");
        assert_eq!(q["code_challenge_method"], "S256");
        assert_eq!(q["code_challenge"], r.pkce.challenge());
        assert_eq!(q["resource"], "https://acme.sendsafely.com");
        assert_eq!(q["scope"], "api:read api:write offline_access");
        assert_eq!(q["state"], r.state);
        assert!(!r.url().contains(r.pkce.verifier()));
    }

    #[test]
    fn redirect_validation() {
        let r = request();
        let good = format!(
            "http://127.0.0.1:49152/callback?code=abc&state={}&iss=https%3A%2F%2Foauth.sendsafely.com",
            r.state
        );
        assert_eq!(
            r.parse_redirect(&RedirectParams::parse(&good)).unwrap(),
            "abc"
        );
        let wrong_state = good.replace(&r.state, "nope");
        assert!(
            r.parse_redirect(&RedirectParams::parse(&wrong_state))
                .is_err()
        );
        let wrong_iss = good.replace("oauth.sendsafely.com", "evil.example");
        assert!(
            r.parse_redirect(&RedirectParams::parse(&wrong_iss))
                .is_err()
        );
        let denied = RedirectParams::parse("?error=access_denied&error_description=User+said+no");
        assert!(
            matches!(r.parse_redirect(&denied), Err(OAuthError::Denied(d)) if d == "User said no")
        );
    }
}
