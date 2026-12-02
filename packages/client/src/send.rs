//! The one-call "send files securely" workflow.

use std::fmt;
use std::path::Path;
use std::sync::Arc;

use sendsafely_crypto::SecureLink;
use sendsafely_models::{FileId, Recipient};
use sendsafely_transport::Transport;

use crate::transfer::{FileSource, TransferEvent, UploadOptions, UploadSource};
use crate::{Client, CreatePackageOptions, Error, FinalizeOptions, PackageHandle, Result};

/// Require SMS verification for a recipient.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendSms {
    /// The recipient's email (must also be in `recipients`).
    pub email: String,
    /// Phone number (prefix with `+` for international numbers).
    pub phone_number: String,
    /// ISO alpha-2 country, used when the number has no `+` prefix.
    pub country: String,
}

/// A step of [`Client::send`], for progress reporting.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SendEvent {
    /// Creating the package.
    CreatingPackage,
    /// The package exists.
    PackageCreated {
        /// Its ID.
        package_id: String,
    },
    /// Progress uploading one file.
    File {
        /// Index into the request's files.
        index: usize,
        /// The transfer event.
        event: TransferEvent,
    },
    /// Adding recipients.
    AddingRecipients,
    /// Encrypting and attaching the message.
    AddingMessage,
    /// Distributing the keycode and finalizing.
    Finalizing,
}

/// A send progress callback.
pub type SendProgressFn = Arc<dyn Fn(&SendEvent) + Send + Sync>;

/// Everything to send in one package.
#[derive(Clone, Default)]
pub struct SendRequest {
    /// Files to upload.
    pub files: Vec<Arc<dyn UploadSource>>,
    /// Recipient emails.
    pub recipients: Vec<String>,
    /// SMS verification requirements.
    pub sms: Vec<SendSms>,
    /// Optional secure message.
    pub message: Option<String>,
    /// Package options (life, label).
    pub package: CreatePackageOptions,
    /// Finalize options (password, notifications).
    pub finalize: FinalizeOptions,
    /// Delete the package if anything fails before finalizing.
    pub cleanup_on_error: bool,
    /// Progress callback.
    pub progress: Option<SendProgressFn>,
}

impl fmt::Debug for SendRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendRequest")
            .field(
                "files",
                &self.files.iter().map(|s| s.name()).collect::<Vec<_>>(),
            )
            .field("recipients", &self.recipients)
            .field("sms", &self.sms)
            .field(
                "message",
                &self
                    .message
                    .as_ref()
                    .map(|m| format!("{} chars", m.chars().count())),
            )
            .field("package", &self.package)
            .field("finalize", &self.finalize)
            .finish_non_exhaustive()
    }
}

impl SendRequest {
    /// An empty request that cleans up on error.
    #[must_use]
    pub fn new() -> Self {
        Self {
            cleanup_on_error: true,
            ..Self::default()
        }
    }

    /// Add a file from disk.
    ///
    /// # Errors
    ///
    /// * [`std::io::Error`] if the file cannot be opened
    pub fn file(mut self, path: impl AsRef<Path>) -> std::io::Result<Self> {
        self.files.push(Arc::new(FileSource::open(path)?));
        Ok(self)
    }

    /// Add any upload source.
    #[must_use]
    pub fn source(mut self, source: Arc<dyn UploadSource>) -> Self {
        self.files.push(source);
        self
    }

    /// Add a recipient.
    #[must_use]
    pub fn recipient(mut self, email: impl Into<String>) -> Self {
        self.recipients.push(email.into());
        self
    }

    /// Attach a secure message.
    #[must_use]
    pub fn message(mut self, message: impl Into<String>) -> Self {
        self.message = Some(message.into());
        self
    }

    /// Set the package lifetime in days.
    #[must_use]
    pub const fn life(mut self, days: u32) -> Self {
        self.package.life = Some(days);
        self
    }

    /// Require SMS verification for a recipient.
    #[must_use]
    pub fn sms(
        mut self,
        email: impl Into<String>,
        phone: impl Into<String>,
        country: impl Into<String>,
    ) -> Self {
        self.sms.push(SendSms {
            email: email.into(),
            phone_number: phone.into(),
            country: country.into(),
        });
        self
    }

    /// Report progress.
    #[must_use]
    pub fn on_progress(mut self, f: impl Fn(&SendEvent) + Send + Sync + 'static) -> Self {
        self.progress = Some(Arc::new(f));
        self
    }
}

/// The result of [`Client::send`].
#[derive(Debug, Clone)]
pub struct SendOutcome {
    /// The package (with keycode).
    pub handle: PackageHandle,
    /// The secure link (contains the keycode; treat as secret).
    pub link: SecureLink,
    /// Whether the package awaits approval.
    pub needs_approval: bool,
    /// Approvers, when approval is needed.
    pub approvers: Vec<String>,
    /// Uploaded file IDs, in request order.
    pub file_ids: Vec<FileId>,
    /// Recipients as added.
    pub recipients: Vec<Recipient>,
}

impl<T: Transport> Client<T> {
    /// Send files and/or a message securely in one call.
    ///
    /// Creates a package, uploads every file, adds recipients (with SMS
    /// verification where requested) and the message, distributes the
    /// keycode to trusted devices, finalizes, and returns the secure link.
    ///
    /// # Errors
    ///
    /// * [`Error::InvalidInput`] if there is nothing to send or no recipients
    /// * Any error from the underlying steps; with `cleanup_on_error` the
    ///   unfinished package is deleted
    pub async fn send(&self, request: SendRequest) -> Result<SendOutcome> {
        if request.files.is_empty() && request.message.as_deref().is_none_or(str::is_empty) {
            return Err(Error::invalid("nothing to send: add a file or a message"));
        }
        if request.recipients.is_empty() {
            return Err(Error::invalid("at least one recipient is required"));
        }
        let progress = request.progress.clone();
        let report = |event: SendEvent| {
            if let Some(f) = &progress {
                f(&event);
            }
        };

        report(SendEvent::CreatingPackage);
        let handle = self.create_package(&request.package).await?;
        report(SendEvent::PackageCreated {
            package_id: handle.id().to_string(),
        });

        match self.populate_and_finalize(&handle, &request, &report).await {
            Ok(outcome) => Ok(outcome),
            Err(e) => {
                if request.cleanup_on_error
                    && let Err(cleanup) = self.delete_package(handle.id()).await
                {
                    log::warn!(
                        "could not delete unfinished package {}: {cleanup}",
                        handle.id()
                    );
                }
                Err(e)
            }
        }
    }

    async fn populate_and_finalize(
        &self,
        handle: &PackageHandle,
        request: &SendRequest,
        report: &(dyn Fn(SendEvent) + Send + Sync),
    ) -> Result<SendOutcome> {
        let mut file_ids = Vec::with_capacity(request.files.len());
        for (index, source) in request.files.iter().enumerate() {
            let file_progress = request.progress.clone().map(|f| {
                Arc::new(move |event: &TransferEvent| {
                    f(&SendEvent::File {
                        index,
                        event: event.clone(),
                    });
                }) as crate::ProgressFn
            });
            let options = UploadOptions {
                progress: file_progress,
                ..UploadOptions::default()
            };
            file_ids.push(self.upload_file(handle, source.as_ref(), &options).await?);
        }

        report(SendEvent::AddingRecipients);
        let mut recipients = Vec::with_capacity(request.recipients.len());
        for email in &request.recipients {
            let recipient = self.add_recipient(handle, email).await?;
            if let Some(sms) = request
                .sms
                .iter()
                .find(|s| s.email.eq_ignore_ascii_case(email.trim()))
            {
                self.set_recipient_phone(
                    handle.id(),
                    &recipient.recipient_id,
                    &sms.phone_number,
                    &sms.country,
                )
                .await?;
            }
            recipients.push(recipient);
        }

        if let Some(message) = request.message.as_deref().filter(|m| !m.is_empty()) {
            report(SendEvent::AddingMessage);
            self.add_message(handle, message).await?;
        }

        report(SendEvent::Finalizing);
        let finalized = self.finalize(handle, &request.finalize).await?;
        let mut handle = handle.clone();
        if let Ok(package) = self.package_info(handle.id().as_str()).await {
            handle.set_package(package);
        }
        Ok(SendOutcome {
            handle,
            link: finalized.link,
            needs_approval: finalized.needs_approval,
            approvers: finalized.approvers,
            file_ids,
            recipients,
        })
    }
}
