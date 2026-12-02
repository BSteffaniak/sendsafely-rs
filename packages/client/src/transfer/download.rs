//! The download engine.

use futures_util::{StreamExt as _, stream};
use sendsafely_crypto::{Passphrase, decrypt_segment};
use sendsafely_models::{DirectoryId, FileId, FileInfo};
use sendsafely_protocol::endpoints::file::{
    DownloadSegment, GetDownloadUrls, GetFileInformation, PresignedUrl,
};
use sendsafely_protocol::{Method, ProtocolError};
use sendsafely_transport::Transport;

use super::URL_BATCH;
use super::progress::{ProgressFn, TransferEvent, emit};
use super::sink::DownloadSink;
use crate::{Client, Error, PackageHandle, Result};

/// Options for [`Client::download_file`].
#[derive(Clone, Default)]
pub struct DownloadOptions {
    /// The workspace directory containing the file.
    pub directory_id: Option<DirectoryId>,
    /// Package password, if the package is password protected.
    pub password: Option<String>,
    /// Always download through the SendSafely proxy instead of S3.
    pub force_proxy: bool,
    /// Progress callback.
    pub progress: Option<ProgressFn>,
}

impl std::fmt::Debug for DownloadOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DownloadOptions")
            .field("directory_id", &self.directory_id)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("force_proxy", &self.force_proxy)
            .field("progress", &self.progress.is_some())
            .finish()
    }
}

struct Ctx<'a> {
    handle: &'a PackageHandle,
    file_id: &'a FileId,
    options: &'a DownloadOptions,
    checksum: String,
    passphrase: Passphrase,
}

impl<T: Transport> Client<T> {
    /// Download and decrypt one file, writing plaintext to `sink` in order.
    ///
    /// Returns the number of plaintext bytes written. On failure the sink is
    /// aborted (a [`crate::FileSink`] removes its partial file).
    ///
    /// # Errors
    ///
    /// * [`Error::NotFound`] if the file is not part of the package
    /// * [`Error::PasswordRequired`] if a password is needed
    /// * [`Error::Crypto`] if a segment fails to decrypt or verify
    pub async fn download_file<K: DownloadSink + ?Sized>(
        &self,
        handle: &PackageHandle,
        file_id: &FileId,
        sink: &mut K,
        options: &DownloadOptions,
    ) -> Result<u64> {
        match self.download_into(handle, file_id, sink, options).await {
            Ok(bytes) => {
                sink.finish()?;
                emit(
                    options.progress.as_ref(),
                    &TransferEvent::Completed { total_bytes: bytes },
                );
                Ok(bytes)
            }
            Err(e) => {
                sink.abort();
                Err(e)
            }
        }
    }

    /// Resolve a file's metadata (from the package, or the directory listing).
    ///
    /// # Errors
    ///
    /// * [`Error::NotFound`] if the file cannot be located
    pub async fn resolve_file(
        &self,
        handle: &PackageHandle,
        file_id: &FileId,
        directory_id: Option<&DirectoryId>,
    ) -> Result<FileInfo> {
        if let Some(file) = handle
            .package()
            .files
            .iter()
            .find(|f| &f.file_id == file_id)
        {
            return Ok(file.clone());
        }
        let details = self
            .call(&GetFileInformation {
                package_id: handle.id().clone(),
                directory_id: directory_id
                    .cloned()
                    .or_else(|| Some(handle.package().root_directory_id.clone()))
                    .filter(|d| !d.is_empty()),
                file_id: file_id.clone(),
            })
            .await?;
        if details.file_id.is_empty() {
            return Err(Error::NotFound(format!("file {file_id}")));
        }
        Ok(FileInfo {
            file_id: details.file_id,
            file_name: details.file_name,
            file_size: details.file_size,
            created_by_email: details.created_by_email,
            parts: details.file_parts,
            file_uploaded: details.uploaded,
            file_uploaded_str: details.uploaded_str,
        })
    }

    async fn download_into<K: DownloadSink + ?Sized>(
        &self,
        handle: &PackageHandle,
        file_id: &FileId,
        sink: &mut K,
        options: &DownloadOptions,
    ) -> Result<u64> {
        let file = self
            .resolve_file(handle, file_id, options.directory_id.as_ref())
            .await?;
        let parts = file.parts.max(1);
        let progress = options.progress.as_ref();
        emit(
            progress,
            &TransferEvent::Started {
                file_name: file.file_name.clone(),
                total_bytes: file.file_size,
                parts,
            },
        );
        let ctx = Ctx {
            handle,
            file_id,
            options,
            checksum: handle.checksum(),
            passphrase: handle.passphrase(),
        };

        let mut bytes_done = 0u64;
        let mut parts_done = 0u64;
        let mut start = 1;
        while start <= parts {
            let end = (start + URL_BATCH - 1).min(parts);
            let mut urls = self.download_urls(&ctx, start, end).await?;
            urls.sort_by_key(|u| u.part);
            urls.retain(|u| u.part >= start && u.part <= end);
            if urls.is_empty() {
                // Fall back to fetching each segment through the proxy.
                urls = (start..=end)
                    .map(|part| PresignedUrl {
                        part,
                        url: String::new(),
                    })
                    .collect();
            }
            let mut segments = stream::iter(urls)
                .map(|url| self.fetch_segment(&ctx, url))
                .buffered(self.config().concurrency.max(1));
            while let Some(plaintext) = segments.next().await {
                let plaintext = plaintext?;
                sink.write(&plaintext)?;
                bytes_done += plaintext.len() as u64;
                parts_done += 1;
                emit(
                    progress,
                    &TransferEvent::Progress {
                        bytes_done,
                        total_bytes: file.file_size.max(bytes_done),
                        parts_done,
                        parts,
                    },
                );
            }
            start = end + 1;
        }
        Ok(bytes_done)
    }

    async fn download_urls(
        &self,
        ctx: &Ctx<'_>,
        start: u64,
        end: u64,
    ) -> Result<Vec<PresignedUrl>> {
        if ctx.options.force_proxy {
            return Ok(Vec::new());
        }
        self.call(&GetDownloadUrls {
            package_id: ctx.handle.id().clone(),
            directory_id: ctx.options.directory_id.clone(),
            file_id: ctx.file_id.clone(),
            start_segment: start,
            end_segment: end,
            checksum: ctx.checksum.clone(),
            force_proxy: false,
            password: ctx.options.password.clone(),
        })
        .await
    }

    async fn fetch_segment(&self, ctx: &Ctx<'_>, url: PresignedUrl) -> Result<Vec<u8>> {
        let progress = ctx.options.progress.as_ref();
        let on_retry = |attempt, reason| {
            emit(
                progress,
                &TransferEvent::Retrying {
                    part: url.part,
                    attempt,
                    reason,
                },
            );
        };
        let encrypted = if url.url.starts_with("http") {
            match self
                .raw_with_retry(Method::Get, &url.url, &[], on_retry)
                .await
            {
                Ok(response) if response.is_success() => response.body,
                failure if self.config().proxy_fallback => {
                    let reason = match failure {
                        Ok(r) => format!("HTTP {}", r.status),
                        Err(e) => e.to_string(),
                    };
                    emit(progress, &TransferEvent::FellBackToProxy { reason });
                    self.fetch_segment_proxy(ctx, url.part).await?
                }
                Ok(response) => {
                    return Err(Error::Protocol(ProtocolError::Http {
                        status: response.status,
                        snippet: format!("S3 rejected segment {}", url.part),
                    }));
                }
                Err(e) => return Err(e),
            }
        } else {
            self.fetch_segment_proxy(ctx, url.part).await?
        };
        Ok(decrypt_segment(&encrypted, &ctx.passphrase)?)
    }

    async fn fetch_segment_proxy(&self, ctx: &Ctx<'_>, part: u64) -> Result<Vec<u8>> {
        let progress = ctx.options.progress.as_ref();
        self.call_retrying_segment(
            &DownloadSegment {
                package_id: ctx.handle.id().clone(),
                directory_id: ctx.options.directory_id.clone(),
                file_id: ctx.file_id.clone(),
                part,
                checksum: ctx.checksum.clone(),
                password: ctx.options.password.clone(),
                api: self.config().upload_type.clone(),
            },
            |attempt, reason| {
                emit(
                    progress,
                    &TransferEvent::Retrying {
                        part,
                        attempt,
                        reason,
                    },
                );
            },
        )
        .await
    }
}
