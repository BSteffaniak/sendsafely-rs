//! Package lifecycle: create, inspect, list, finalize, open links.

use std::fmt;

use sendsafely_crypto::{Keycode, Passphrase, SecureLink, checksum, passphrase};
use sendsafely_models::{
    DirectoryId, Package, PackageCode, PackageId, PackageList, PackageSummary,
};
use sendsafely_protocol::endpoints::package::{
    CreatePackage, DeletePackage, DeleteTempPackage, FinalizePackage, GetPackageInformation,
    ListPackages, NotifyRecipients, PackageListKind, SearchOrganizationPackages,
    UpdatePackageLabel, UpdatePackageLife,
};
use sendsafely_transport::Transport;

use crate::{Client, Error, Result};

/// Safety cap on rows fetched by [`Client::all_packages`].
const MAX_LISTED: u64 = 10_000;

/// A package plus its keycode: everything needed to upload into it,
/// finalize it, or download from it.
#[derive(Clone)]
pub struct PackageHandle {
    package: Package,
    keycode: Keycode,
}

impl fmt::Debug for PackageHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PackageHandle")
            .field("package_id", &self.package.package_id)
            .field("package_code", &self.package.package_code)
            .field("state", &self.package.state)
            .field("keycode", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl PackageHandle {
    /// Combine package information with its keycode.
    #[must_use]
    pub const fn new(package: Package, keycode: Keycode) -> Self {
        Self { package, keycode }
    }

    /// The package information (as of the last refresh).
    #[must_use]
    pub const fn package(&self) -> &Package {
        &self.package
    }

    /// The package ID.
    #[must_use]
    pub const fn id(&self) -> &PackageId {
        &self.package.package_id
    }

    /// The package code.
    #[must_use]
    pub const fn code(&self) -> &PackageCode {
        &self.package.package_code
    }

    /// The keycode. Never log it.
    #[must_use]
    pub const fn keycode(&self) -> &Keycode {
        &self.keycode
    }

    /// The encryption passphrase.
    #[must_use]
    pub fn passphrase(&self) -> Passphrase {
        passphrase(&self.package.server_secret, &self.keycode)
    }

    /// The keycode checksum.
    #[must_use]
    pub fn checksum(&self) -> String {
        checksum(&self.keycode, &self.package.package_code)
    }

    /// The root directory for workspace uploads (`None` for regular packages).
    #[must_use]
    pub fn workspace_root(&self) -> Option<DirectoryId> {
        (self.package.is_workspace && !self.package.root_directory_id.is_empty())
            .then(|| self.package.root_directory_id.clone())
    }

    /// Replace the package information (after a refresh).
    pub fn set_package(&mut self, package: Package) {
        self.package = package;
    }

    /// A secure link to this package on `host`
    /// (`{host}/receive/?packageCode=…#keyCode=…`).
    ///
    /// # Errors
    ///
    /// * [`Error::InvalidInput`] if the package is temporary or deleted
    pub fn link(&self, host: &str) -> Result<SecureLink> {
        if !self.package.state.is_linkable() {
            return Err(Error::invalid(format!(
                "cannot link a package in state {}",
                self.package.state.label()
            )));
        }
        Ok(SecureLink::for_package(
            host,
            &self.package.package_code,
            self.keycode.clone(),
        )?)
    }
}

/// Options for [`Client::create_package`].
#[derive(Debug, Clone, Default)]
pub struct CreatePackageOptions {
    /// Create a workspace (virtual data room).
    pub workspace: bool,
    /// Label (workspace name).
    pub label: Option<String>,
    /// Lifetime in days (0 = never expires).
    pub life: Option<u32>,
    /// Create on behalf of another user (organization admins).
    pub on_behalf_of: Option<String>,
}

/// Options for [`Client::finalize`].
#[derive(Clone, Default)]
pub struct FinalizeOptions {
    /// Require recipients to enter this password.
    pub password: Option<String>,
    /// Hide recipients from each other.
    pub undisclosed_recipients: bool,
    /// Let recipients reply to everyone.
    pub allow_reply_all: bool,
    /// Ask SendSafely to email recipients the link. This sends the keycode
    /// to the server; leave off to distribute the link yourself.
    pub notify_recipients: bool,
}

impl fmt::Debug for FinalizeOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FinalizeOptions")
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("undisclosed_recipients", &self.undisclosed_recipients)
            .field("allow_reply_all", &self.allow_reply_all)
            .field("notify_recipients", &self.notify_recipients)
            .finish()
    }
}

/// A finalized package.
#[derive(Debug, Clone)]
pub struct Finalized {
    /// The secure link (contains the keycode; treat as secret).
    pub link: SecureLink,
    /// Whether the package awaits approval.
    pub needs_approval: bool,
    /// Approvers, when approval is needed.
    pub approvers: Vec<String>,
}

impl<T: Transport> Client<T> {
    /// Create a package (or workspace) and generate its keycode.
    ///
    /// Workspaces immediately receive the keycode on every trusted device
    /// (otherwise they could never be reopened); if that fails, the
    /// workspace is deleted.
    ///
    /// # Errors
    ///
    /// * [`Error`] for API or network failures
    pub async fn create_package(&self, options: &CreatePackageOptions) -> Result<PackageHandle> {
        if options.workspace {
            self.require_keycode_access("creating a workspace")?;
        }
        let created = self
            .call(&CreatePackage {
                workspace: options.workspace,
                package_user_email: options.on_behalf_of.clone(),
            })
            .await?;
        let keycode = Keycode::generate();
        let package = self.package_info(created.package_id.as_str()).await?;
        let mut handle = PackageHandle::new(package, keycode);

        let setup = async {
            if options.workspace {
                self.sync_keycode(&handle).await?;
            }
            if let Some(label) = &options.label {
                self.set_package_label(handle.id(), label).await?;
            }
            if let Some(life) = options.life {
                self.set_package_life(handle.id(), life).await?;
            }
            Ok::<_, Error>(())
        };
        if let Err(e) = setup.await {
            log::warn!("package setup failed; deleting {}: {e}", handle.id());
            let _ = self
                .call(&DeletePackage {
                    package_id: handle.id().clone(),
                })
                .await;
            return Err(e);
        }
        if options.label.is_some() || options.life.is_some() {
            let refreshed = self.package_info(handle.id().as_str()).await?;
            handle.set_package(refreshed);
        }
        Ok(handle)
    }

    /// Fetch full package information by package ID or package code.
    ///
    /// # Errors
    ///
    /// * [`Error::Api`] with `UNKNOWN_PACKAGE` if it does not exist
    pub async fn package_info(&self, package_id_or_code: &str) -> Result<Package> {
        self.call(&GetPackageInformation {
            package: package_id_or_code.to_owned(),
        })
        .await
    }

    /// Refresh a handle's package information.
    ///
    /// # Errors
    ///
    /// * [`Error`] for API or network failures
    pub async fn refresh(&self, handle: &mut PackageHandle) -> Result<()> {
        let package = self.package_info(handle.id().as_str()).await?;
        handle.set_package(package);
        Ok(())
    }

    /// Fetch one page of a package list.
    ///
    /// # Errors
    ///
    /// * [`Error`] for API or network failures
    pub async fn list_packages(
        &self,
        kind: PackageListKind,
        row_index: u64,
    ) -> Result<PackageList> {
        self.call(&ListPackages {
            kind,
            row_index,
            page_size: self.config().page_size,
        })
        .await
    }

    /// Fetch every package in a list, following pagination.
    ///
    /// # Errors
    ///
    /// * [`Error`] for API or network failures
    pub async fn all_packages(&self, kind: PackageListKind) -> Result<Vec<PackageSummary>> {
        let page_size = self.config().page_size.max(1);
        let mut all = Vec::new();
        let mut row = 0;
        loop {
            let page = self.list_packages(kind, row).await?;
            let count = page.packages.len() as u64;
            all.extend(page.packages);
            row += count;
            let total = page.pagination.as_ref().map_or(0, |p| p.total);
            let exhausted =
                count < page_size || (total > 0 && row >= total) || page.pagination.is_none();
            if exhausted || count == 0 || row >= MAX_LISTED {
                break;
            }
        }
        Ok(all)
    }

    /// Search all packages in the organization (administrators).
    ///
    /// # Errors
    ///
    /// * [`Error`] for API or network failures (or insufficient privileges)
    pub async fn search_organization_packages(
        &self,
        query: &SearchOrganizationPackages,
    ) -> Result<PackageList> {
        self.call(query).await
    }

    /// Archive (delete) a package.
    ///
    /// # Errors
    ///
    /// * [`Error`] for API or network failures
    pub async fn delete_package(&self, package_id: &PackageId) -> Result<()> {
        self.call(&DeletePackage {
            package_id: package_id.clone(),
        })
        .await
    }

    /// Delete a temporary (never finalized) package.
    ///
    /// # Errors
    ///
    /// * [`Error`] for API or network failures
    pub async fn delete_temp_package(&self, package_id: &PackageId) -> Result<()> {
        self.call(&DeleteTempPackage {
            package_id: package_id.clone(),
        })
        .await
    }

    /// Set the package lifetime in days (0 = never expires).
    ///
    /// # Errors
    ///
    /// * [`Error`] for API or network failures
    pub async fn set_package_life(&self, package_id: &PackageId, days: u32) -> Result<()> {
        self.call(&UpdatePackageLife {
            package_id: package_id.clone(),
            life: days,
        })
        .await
    }

    /// Set the package (workspace) label.
    ///
    /// # Errors
    ///
    /// * [`Error`] for API or network failures
    pub async fn set_package_label(&self, package_id: &PackageId, label: &str) -> Result<()> {
        self.call(&UpdatePackageLabel {
            package_id: package_id.clone(),
            label: label.to_owned(),
        })
        .await
    }

    /// Finalize a package: encrypt the keycode to every trusted device that
    /// should receive it, seal the package, and build the secure link.
    ///
    /// # Errors
    ///
    /// * [`Error::Api`] e.g. `APPROVER_REQUIRED`, `LIMIT_EXCEEDED`
    pub async fn finalize(
        &self,
        handle: &PackageHandle,
        options: &FinalizeOptions,
    ) -> Result<Finalized> {
        // Give every trusted device the keycode. Under OAuth the server may
        // refuse device operations; the link still carries the keycode then.
        match self.sync_keycode(handle).await {
            Ok(_) => {}
            Err(Error::UnsupportedWithOAuth(op)) => {
                log::info!("{op} unavailable with this OAuth token; recipients use the link");
            }
            Err(e) => return Err(e),
        }
        let outcome = self
            .call_once(&FinalizePackage {
                package_id: handle.id().clone(),
                checksum: handle.checksum(),
                password: options.password.clone(),
                undisclosed_recipients: options.undisclosed_recipients,
                allow_reply_all: options.allow_reply_all,
            })
            .await?;
        let link = if outcome.base_link.trim().is_empty() {
            SecureLink::for_package(self.host(), handle.code(), handle.keycode().clone())?
        } else {
            SecureLink::from_base(&outcome.base_link, handle.keycode().clone())?
        };
        if options.notify_recipients {
            self.call(&NotifyRecipients {
                package_id: handle.id().clone(),
                keycode: handle.keycode().expose().to_owned(),
            })
            .await?;
        }
        Ok(Finalized {
            link,
            needs_approval: outcome.needs_approval,
            approvers: outcome.approvers,
        })
    }

    /// Open a package from a secure link.
    ///
    /// # Errors
    ///
    /// * [`Error::Api`] if the package is unknown or not shared with you
    pub async fn open_link(&self, link: &SecureLink) -> Result<PackageHandle> {
        if !link.host().eq_ignore_ascii_case(self.host()) {
            log::warn!(
                "link host {} differs from client host {}",
                link.host(),
                self.host()
            );
        }
        let package = self.package_info(link.package_code().as_str()).await?;
        Ok(PackageHandle::new(package, link.keycode().clone()))
    }

    /// Open a package by ID with a known keycode.
    ///
    /// # Errors
    ///
    /// * [`Error`] for API or network failures
    pub async fn open_with_keycode(
        &self,
        package_id_or_code: &str,
        keycode: Keycode,
    ) -> Result<PackageHandle> {
        let package = self.package_info(package_id_or_code).await?;
        Ok(PackageHandle::new(package, keycode))
    }
}
