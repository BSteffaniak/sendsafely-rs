#![cfg_attr(feature = "fail-on-warnings", deny(warnings))]
#![warn(clippy::all, clippy::pedantic, clippy::nursery, clippy::cargo)]
#![allow(clippy::multiple_crate_versions)]
#![forbid(unsafe_code)]

//! A blocking facade over the SendSafely SDK, for synchronous programs and
//! scripts. It owns a single-threaded Tokio runtime and drives the async
//! [`sendsafely::Client`] on it.
//!
//! ```no_run
//! use sendsafely_blocking::BlockingClient;
//! use sendsafely::{Client, SendRequest};
//!
//! # fn main() -> sendsafely::Result<()> {
//! let client = BlockingClient::new(
//!     Client::builder("https://acme.sendsafely.com").api_key("KEY", "SECRET"),
//! )?;
//! let outcome = client.send(SendRequest::new().file("a.pdf")?.recipient("bob@example.com"))?;
//! println!("{}", outcome.link.expose_url());
//! # Ok(())
//! # }
//! ```
//!
//! Do not use this from inside an async runtime; use the async client there.

use std::future::Future;
use std::path::{Path, PathBuf};

use sendsafely::models::{Package, PackageId, PackageSummary, UserInfo};
use sendsafely::{
    ClientBuilder, DeviceKey, DownloadOptions, Error, FileSink, PackageHandle, PackageListKind,
    ReqwestClient, Result, SecureLink, SendOutcome, SendRequest,
};

/// A synchronous SendSafely client.
#[derive(Debug)]
pub struct BlockingClient {
    runtime: tokio::runtime::Runtime,
    client: ReqwestClient,
}

impl BlockingClient {
    /// Build a blocking client from a configured builder.
    ///
    /// # Errors
    ///
    /// * [`Error::Io`] if the runtime cannot be created
    /// * [`Error::Transport`] if the HTTP client cannot be initialized
    pub fn new(builder: ClientBuilder<()>) -> Result<Self> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        // reqwest must be constructed inside the runtime context.
        let client = {
            let _guard = runtime.enter();
            builder.build_reqwest()?
        };
        Ok(Self { runtime, client })
    }

    /// The underlying async client.
    #[must_use]
    pub const fn inner(&self) -> &ReqwestClient {
        &self.client
    }

    /// Run any async client operation to completion.
    pub fn block_on<F, R>(&self, f: impl FnOnce(ReqwestClient) -> F) -> R
    where
        F: Future<Output = R>,
    {
        self.runtime.block_on(f(self.client.clone()))
    }

    /// Verify credentials; returns the account email.
    ///
    /// # Errors
    ///
    /// * See [`sendsafely::Client::verify_credentials`]
    pub fn verify_credentials(&self) -> Result<String> {
        self.block_on(|c| async move { c.verify_credentials().await })
    }

    /// The authenticated user.
    ///
    /// # Errors
    ///
    /// * See [`sendsafely::Client::user_info`]
    pub fn user_info(&self) -> Result<UserInfo> {
        self.block_on(|c| async move { c.user_info().await })
    }

    /// Send files and/or a message.
    ///
    /// # Errors
    ///
    /// * See [`sendsafely::Client::send`]
    pub fn send(&self, request: SendRequest) -> Result<SendOutcome> {
        self.block_on(|c| async move { c.send(request).await })
    }

    /// Open a package from a secure link.
    ///
    /// # Errors
    ///
    /// * See [`sendsafely::Client::open_link`]
    pub fn open_link(&self, link: &SecureLink) -> Result<PackageHandle> {
        self.block_on(|c| async move { c.open_link(link).await })
    }

    /// Open a package with a trusted-device key.
    ///
    /// # Errors
    ///
    /// * See [`sendsafely::Client::open_with_device`]
    pub fn open_with_device(
        &self,
        package_id: &PackageId,
        device: &DeviceKey,
    ) -> Result<PackageHandle> {
        self.block_on(|c| async move { c.open_with_device(package_id, device).await })
    }

    /// Download every file of a package into `directory`; returns the paths written.
    ///
    /// # Errors
    ///
    /// * See [`sendsafely::Client::download_file`]
    pub fn download_all(&self, package: &PackageHandle, directory: &Path) -> Result<Vec<PathBuf>> {
        self.block_on(|c| async move {
            let mut written = Vec::new();
            for file in &package.package().files {
                let mut sink = FileSink::in_directory(directory, &file.file_name)?;
                c.download_file(
                    package,
                    &file.file_id,
                    &mut sink,
                    &DownloadOptions::default(),
                )
                .await?;
                written.push(sink.destination().to_path_buf());
            }
            Ok::<_, Error>(written)
        })
    }

    /// Fetch and decrypt the package message.
    ///
    /// # Errors
    ///
    /// * See [`sendsafely::Client::read_message`]
    pub fn read_message(&self, package: &PackageHandle) -> Result<Option<String>> {
        self.block_on(|c| async move { c.read_message(package).await })
    }

    /// Every package in a list.
    ///
    /// # Errors
    ///
    /// * See [`sendsafely::Client::all_packages`]
    pub fn packages(&self, kind: PackageListKind) -> Result<Vec<PackageSummary>> {
        self.block_on(|c| async move { c.all_packages(kind).await })
    }

    /// Package information.
    ///
    /// # Errors
    ///
    /// * See [`sendsafely::Client::package_info`]
    pub fn package_info(&self, id_or_code: &str) -> Result<Package> {
        self.block_on(|c| async move { c.package_info(id_or_code).await })
    }

    /// Archive a package.
    ///
    /// # Errors
    ///
    /// * See [`sendsafely::Client::delete_package`]
    pub fn delete_package(&self, package_id: &PackageId) -> Result<()> {
        self.block_on(|c| async move { c.delete_package(package_id).await })
    }
}
