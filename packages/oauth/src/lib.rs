#![cfg_attr(feature = "fail-on-warnings", deny(warnings))]
#![warn(clippy::all, clippy::pedantic, clippy::nursery, clippy::cargo)]
#![allow(clippy::multiple_crate_versions)]
#![forbid(unsafe_code)]

//! OAuth 2.1 for SendSafely: browser sign-in for native apps.
//!
//! SendSafely's authorization server (`https://oauth.sendsafely.com`) supports
//! the authorization-code grant with PKCE (S256), rotating refresh tokens,
//! revocation, and Client ID Metadata Documents, so a native app needs no
//! pre-registration: its `client_id` is the HTTPS URL of a small JSON
//! document describing it.
//!
//! The flow for a CLI or TUI (RFC 8252):
//!
//! 1. [`discover`] the server metadata.
//! 2. Bind a [`loopback`] listener (feature `loopback`) for the redirect.
//! 3. Build an [`AuthorizationRequest`] and open its URL in the browser.
//! 4. Receive the redirect, [`AuthorizationRequest::parse_redirect`] it
//!    (state and issuer are verified), then [`exchange_code`].
//! 5. Keep the [`TokenSet`]; [`refresh`] before expiry. Refresh tokens
//!    rotate on every use — always persist the newest one, because reusing an
//!    old one revokes the whole token family.
//!
//! Access tokens are audience-bound to the SendSafely host (resource
//! indicator, RFC 8707), so pass the same host you give the API client.

mod authorize;
mod error;
#[cfg(feature = "loopback")]
pub mod loopback;
mod metadata;
mod pkce;
mod token;

pub use authorize::{AuthorizationRequest, RedirectParams};
pub use error::OAuthError;
pub use metadata::{AuthServerMetadata, DEFAULT_ISSUER, discover};
pub use pkce::Pkce;
pub use token::{TokenSet, exchange_code, refresh, revoke};

/// Scopes needed for full API access with a refresh token.
pub const DEFAULT_SCOPES: &[&str] = &["api:read", "api:write", "offline_access"];

/// The `ssafe`/SDK default client ID: a Client ID Metadata Document.
pub const DEFAULT_CLIENT_ID: &str = "https://bsteffaniak.github.io/sendsafely-rs/oauth/ssafe.json";
