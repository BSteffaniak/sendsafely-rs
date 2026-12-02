#![cfg_attr(feature = "fail-on-warnings", deny(warnings))]
#![warn(clippy::all, clippy::pedantic, clippy::nursery, clippy::cargo)]
#![allow(clippy::multiple_crate_versions)]
#![forbid(unsafe_code)]

//! # SendSafely for Rust
//!
//! End-to-end encrypted file transfer with [SendSafely](https://www.sendsafely.com).
//! Files and messages are encrypted on your machine with OpenPGP; the server
//! never sees plaintext or the keycode that unlocks it.
//!
//! ## Send
//!
//! ```no_run
//! # #[cfg(feature = "reqwest")]
//! # async fn demo() -> sendsafely::Result<()> {
//! use sendsafely::{Client, SendRequest};
//!
//! let client = Client::builder("https://acme.sendsafely.com")
//!     .api_key("API_KEY", "API_SECRET")
//!     .build_reqwest()?;
//!
//! let outcome = client
//!     .send(
//!         SendRequest::new()
//!             .file("quarterly-report.pdf")?
//!             .recipient("cfo@example.com")
//!             .message("Numbers attached.")
//!             .life(7),
//!     )
//!     .await?;
//! println!("Share this link: {}", outcome.link.expose_url());
//! # Ok(())
//! # }
//! ```
//!
//! ## Receive
//!
//! ```no_run
//! # #[cfg(feature = "reqwest")]
//! # async fn demo(link: &str) -> sendsafely::Result<()> {
//! use sendsafely::{Client, DownloadOptions, FileSink, SecureLink};
//!
//! let client = Client::builder("https://acme.sendsafely.com")
//!     .api_key("API_KEY", "API_SECRET")
//!     .build_reqwest()?;
//! let package = client.open_link(&SecureLink::parse(link)?).await?;
//! for file in &package.package().files {
//!     let mut sink = FileSink::in_directory(".", &file.file_name)?;
//!     client
//!         .download_file(&package, &file.file_id, &mut sink, &DownloadOptions::default())
//!         .await?;
//! }
//! if let Some(message) = client.read_message(&package).await? {
//!     println!("{message}");
//! }
//! # Ok(())
//! # }
//! ```
//!
//! ## Runtimes
//!
//! The SDK is runtime-agnostic. Pick a transport with a feature:
//!
//! | Feature | Transport |
//! |---|---|
//! | `reqwest` (default) | Tokio + reqwest (rustls) |
//! | `reqwest-native-tls` | Tokio + reqwest (platform TLS) |
//! | `switchy` | switchy native HTTP on the switchy executor |
//! | `testing` | in-memory `MockTransport` |
//!
//! Or implement [`transport::Transport`] for any other HTTP stack.
//!
//! ## Crate layout
//!
//! * [`models`]: wire types (packages, files, recipients, …)
//! * [`crypto`]: keycodes, checksums, OpenPGP, trusted-device keys, links
//! * [`protocol`]: sans-IO endpoint definitions and request signing
//! * [`transport`]: the transport trait and implementations
//! * the root: the high-level [`Client`]

pub use sendsafely_client::*;
pub use sendsafely_crypto::{DeviceKeyPair, Keycode, SecureLink};

/// Wire models.
pub mod models {
    pub use sendsafely_models::*;
}

/// Client-side cryptography.
pub mod crypto {
    pub use sendsafely_crypto::*;
}

/// Sans-IO protocol: endpoints, signing, decoding.
pub mod protocol {
    pub use sendsafely_protocol::*;
}

/// HTTP transports.
pub mod transport {
    pub use sendsafely_transport::*;
}

/// Package list kinds for [`Client::list_packages`] / [`Client::all_packages`].
pub use sendsafely_protocol::endpoints::package::PackageListKind;

/// Contact group scopes for [`Client::contact_groups`].
pub use sendsafely_protocol::endpoints::group::ContactGroupScope;

/// API-key generation outcomes for [`Client::generate_api_key`].
pub use sendsafely_protocol::endpoints::auth::{GenerateKeyOutcome, GeneratedApiKey};

/// A client on the default Tokio/reqwest transport.
#[cfg(any(feature = "reqwest", feature = "reqwest-native-tls"))]
pub type ReqwestClient = Client<sendsafely_transport::ReqwestTransport>;

/// A client on the switchy native transport.
#[cfg(feature = "switchy")]
pub type SwitchyClient = Client<sendsafely_transport::SwitchyTransport>;
