#![cfg_attr(feature = "fail-on-warnings", deny(warnings))]
#![warn(clippy::all, clippy::pedantic, clippy::nursery, clippy::cargo)]
#![allow(clippy::multiple_crate_versions)]
#![forbid(unsafe_code)]

//! Sans-IO SendSafely protocol.
//!
//! Every API operation is a type implementing [`Endpoint`]: it knows its
//! method, path, and body, and how to decode the response envelope. Turning
//! an endpoint into bytes ([`build_request`]) and bytes back into a typed
//! result ([`Endpoint::decode`]) are pure functions, so any HTTP stack (or a
//! test double) can drive the protocol.
//!
//! Wire quirks of the SendSafely API are encoded here once:
//!
//! * the signature covers `apiKey + path + timestamp + body`, where `path`
//!   includes `/api/v2.0`, excludes the query string, and keeps its exact
//!   trailing slash
//! * several payloads come back in the envelope's `message` field
//!   (file IDs, the finalize link, encrypted keycodes and messages)
//! * the Java SDK's "GET with a body" calls are really POSTs
//! * upload `filePart` numbers are serialized as strings

mod credentials;
pub mod endpoints;
mod envelope;
mod error;
mod request;

pub use credentials::Credentials;
pub use envelope::Envelope;
pub use error::ProtocolError;
pub use request::{
    ApiBase, Endpoint, HttpRequest, HttpResponse, Method, RequestBody, RequestContext,
    build_request, format_timestamp, seg,
};

/// Version string sent in the `ss-sdk-version` header.
pub const SDK_VERSION: &str = concat!("sendsafely-rust/", env!("CARGO_PKG_VERSION"));

/// Default `uploadType` sent with file and message uploads.
///
/// The server expects one of the official SDK identifiers; the Rust SDK
/// speaks the same wire protocol as the Java SDK's proxy upload path.
pub const DEFAULT_UPLOAD_TYPE: &str = "JAVA_API";
