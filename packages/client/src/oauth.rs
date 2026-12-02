//! OAuth sessions: bearer tokens that refresh themselves.

use std::fmt;
use std::sync::Arc;

use futures_util::lock::Mutex;
use sendsafely_oauth::{AuthServerMetadata, OAuthError, TokenSet, refresh, revoke};
use sendsafely_transport::Transport;
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

/// Refresh this long before the access token expires.
const REFRESH_MARGIN: Duration = Duration::seconds(60);

/// Called with the new token set after every refresh.
pub type RefreshCallback = Arc<dyn Fn(&TokenSet) + Send + Sync>;

/// An OAuth session for one SendSafely host.
///
/// The client asks it for an access token before each request; it refreshes
/// shortly before expiry and once more if the API rejects a token. Refresh
/// tokens rotate, so register [`OAuthSession::on_refresh`] to persist the
/// newest token set — losing it means signing in again, and reusing a
/// rotated token revokes the whole session.
pub struct OAuthSession {
    metadata: AuthServerMetadata,
    client_id: String,
    resource: String,
    tokens: Mutex<TokenSet>,
    on_refresh: Option<RefreshCallback>,
}

impl fmt::Debug for OAuthSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthSession")
            .field("issuer", &self.metadata.issuer)
            .field("client_id", &self.client_id)
            .field("resource", &self.resource)
            .finish_non_exhaustive()
    }
}

impl OAuthSession {
    /// Wrap tokens from a completed sign-in (or loaded from storage).
    #[must_use]
    pub fn new(
        metadata: AuthServerMetadata,
        client_id: impl Into<String>,
        resource: impl Into<String>,
        tokens: TokenSet,
    ) -> Self {
        Self {
            metadata,
            client_id: client_id.into(),
            resource: resource.into().trim_end_matches('/').to_owned(),
            tokens: Mutex::new(tokens),
            on_refresh: None,
        }
    }

    /// Persist rotated tokens.
    #[must_use]
    pub fn on_refresh(mut self, callback: impl Fn(&TokenSet) + Send + Sync + 'static) -> Self {
        self.on_refresh = Some(Arc::new(callback));
        self
    }

    /// The resource (SendSafely host) the tokens are bound to.
    #[must_use]
    pub fn resource(&self) -> &str {
        &self.resource
    }

    /// A snapshot of the current tokens.
    pub async fn tokens(&self) -> TokenSet {
        self.tokens.lock().await.clone()
    }

    /// A valid access token, refreshing if it is about to expire.
    ///
    /// # Errors
    ///
    /// * [`OAuthError`] if a needed refresh fails
    pub async fn access_token<T: Transport>(
        &self,
        transport: &T,
    ) -> Result<Zeroizing<String>, OAuthError> {
        let mut tokens = self.tokens.lock().await;
        if tokens.expires_within(REFRESH_MARGIN, OffsetDateTime::now_utc()) {
            self.refresh_locked(transport, &mut tokens).await?;
        }
        Ok(tokens.access_token.clone())
    }

    /// Refresh after the API rejected `rejected`, unless another request
    /// already refreshed it.
    ///
    /// # Errors
    ///
    /// * [`OAuthError`] if the refresh fails
    pub async fn refresh_after_rejection<T: Transport>(
        &self,
        transport: &T,
        rejected: &str,
    ) -> Result<Zeroizing<String>, OAuthError> {
        let mut tokens = self.tokens.lock().await;
        if tokens.access_token.as_str() == rejected {
            self.refresh_locked(transport, &mut tokens).await?;
        }
        Ok(tokens.access_token.clone())
    }

    async fn refresh_locked<T: Transport>(
        &self,
        transport: &T,
        tokens: &mut TokenSet,
    ) -> Result<(), OAuthError> {
        let Some(refresh_token) = tokens.refresh_token.clone() else {
            return Err(OAuthError::Server {
                error: "invalid_grant".into(),
                description: Some("no refresh token; sign in again".into()),
            });
        };
        let fresh = refresh(
            transport,
            &self.metadata,
            &self.client_id,
            &refresh_token,
            &self.resource,
        )
        .await?;
        *tokens = fresh;
        if let Some(callback) = &self.on_refresh {
            callback(tokens);
        }
        Ok(())
    }

    /// Revoke the refresh token (sign out everywhere this session was used).
    ///
    /// # Errors
    ///
    /// * [`OAuthError`] if revocation fails
    pub async fn sign_out<T: Transport>(&self, transport: &T) -> Result<(), OAuthError> {
        let token: Zeroizing<String> = {
            let tokens = self.tokens.lock().await;
            tokens
                .refresh_token
                .clone()
                .unwrap_or_else(|| tokens.access_token.clone())
        };
        revoke(transport, &self.metadata, &self.client_id, &token).await
    }
}
