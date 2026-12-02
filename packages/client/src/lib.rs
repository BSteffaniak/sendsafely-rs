#![cfg_attr(feature = "fail-on-warnings", deny(warnings))]
#![warn(clippy::all, clippy::pedantic, clippy::nursery, clippy::cargo)]
#![allow(clippy::multiple_crate_versions)]
#![forbid(unsafe_code)]

//! High-level asynchronous SendSafely client.
//!
//! [`Client`] wraps a [`Transport`](sendsafely_transport::Transport) and
//! credentials, and exposes every SendSafely operation plus end-to-end
//! workflows:
//!
//! * [`Client::send`]: create a package, upload files, add recipients and a
//!   message, sync the keycode to trusted devices, finalize, return the link.
//! * [`Client::open_link`] + [`Client::download_file`]: receive and decrypt.
//! * [`Client::keycode_from_device`]: recover a keycode with a trusted-device
//!   key (no link needed).
//!
//! The client is runtime-agnostic: it never spawns tasks. Concurrency within
//! a transfer is cooperative (`futures` combinators), so the futures run on
//! whatever executor polls them. Dropping a future cancels its work.

mod account;
mod client;
mod config;
mod contacts;
mod error;
mod keys;
mod messages;
mod oauth;
mod packages;
mod recipients;
mod send;
pub mod transfer;
mod workspace;

pub use workspace::DirectoryTree;

pub use client::{Client, ClientBuilder};
pub use config::{ClientConfig, RetryPolicy, UploadMode};
pub use error::Error;
pub use keys::{DeviceKey, RegisteredDevice};
pub use oauth::{OAuthSession, RefreshCallback};
pub use packages::{CreatePackageOptions, FinalizeOptions, Finalized, PackageHandle};
pub use send::{SendEvent, SendOutcome, SendProgressFn, SendRequest, SendSms};
pub use sendsafely_oauth as oauth_flow;
pub use transfer::{
    BytesSource, DownloadOptions, DownloadSink, FileSink, FileSource, ProgressFn, TransferEvent,
    UploadOptions, UploadSource, VecSink,
};

/// Convenient result alias.
pub type Result<T, E = Error> = std::result::Result<T, E>;
