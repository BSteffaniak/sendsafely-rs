//! The upload engine.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use futures_util::{StreamExt as _, TryStreamExt as _, stream};
use sendsafely_crypto::{Passphrase, encrypt_segment};
use sendsafely_models::{DirectoryId, FileId};
use sendsafely_protocol::endpoints::file::{
    CreateFile, GetUploadUrls, PresignedUrl, UploadComplete, UploadSegment,
};
use sendsafely_protocol::{Endpoint, Method, ProtocolError};
use sendsafely_transport::Transport;

use super::layout::SegmentLayout;
use super::progress::{ProgressFn, TransferEvent, emit};
use super::source::UploadSource;
use crate::{Client, Error, PackageHandle, Result, UploadMode};

/// Options for [`Client::upload_file`].
#[derive(Clone, Default)]
pub struct UploadOptions {
    /// Upload into a workspace directory (defaults to the package root).
    pub directory_id: Option<DirectoryId>,
    /// Override the client's upload mode for this file.
    pub mode: Option<UploadMode>,
    /// Progress callback.
    pub progress: Option<ProgressFn>,
}

impl std::fmt::Debug for UploadOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UploadOptions")
            .field("directory_id", &self.directory_id)
            .field("mode", &self.mode)
            .field("progress", &self.progress.is_some())
            .finish()
    }
}

/// Shared progress state across concurrent segment workers.
struct Tracker<'a> {
    layout: SegmentLayout,
    progress: Option<&'a ProgressFn>,
    bytes: AtomicU64,
    parts: AtomicU64,
    done: Mutex<BTreeSet<u64>>,
}

impl<'a> Tracker<'a> {
    const fn new(layout: SegmentLayout, progress: Option<&'a ProgressFn>) -> Self {
        Self {
            layout,
            progress,
            bytes: AtomicU64::new(0),
            parts: AtomicU64::new(0),
            done: Mutex::new(BTreeSet::new()),
        }
    }

    fn is_done(&self, part: u64) -> bool {
        self.done
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&part)
    }

    fn finish_part(&self, part: u64, bytes: u64) {
        let newly = self
            .done
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(part);
        if !newly {
            return;
        }
        let bytes_done = self.bytes.fetch_add(bytes, Ordering::Relaxed) + bytes;
        let parts_done = self.parts.fetch_add(1, Ordering::Relaxed) + 1;
        emit(
            self.progress,
            &TransferEvent::Progress {
                bytes_done,
                total_bytes: self.layout.size(),
                parts_done,
                parts: self.layout.parts(),
            },
        );
    }

    fn retry(&self, part: u64, attempt: u32, reason: String) {
        emit(
            self.progress,
            &TransferEvent::Retrying {
                part,
                attempt,
                reason,
            },
        );
    }
}

/// Everything a segment worker needs.
struct Job<'a, S: ?Sized> {
    handle: &'a PackageHandle,
    file_id: &'a FileId,
    source: &'a S,
    passphrase: &'a Passphrase,
    directory_id: Option<&'a DirectoryId>,
    tracker: &'a Tracker<'a>,
}

impl<T: Transport> Client<T> {
    /// Encrypt and upload one file into a package (or workspace directory).
    ///
    /// Returns the new file's ID. On S3 failure the remaining segments are
    /// sent through the SendSafely proxy when `proxy_fallback` is enabled.
    ///
    /// # Errors
    ///
    /// * [`Error::Io`] if the source cannot be read
    /// * [`Error::Api`] / [`Error::Transport`] for server or network failures
    pub async fn upload_file<S: UploadSource + ?Sized>(
        &self,
        handle: &PackageHandle,
        source: &S,
        options: &UploadOptions,
    ) -> Result<FileId> {
        let mode = options.mode.unwrap_or_else(|| self.config().upload_mode);
        let layout = SegmentLayout::for_mode(mode, source.len());
        let progress = options.progress.as_ref();
        emit(
            progress,
            &TransferEvent::Started {
                file_name: source.name().to_owned(),
                total_bytes: layout.size(),
                parts: layout.parts(),
            },
        );

        let directory_id = options
            .directory_id
            .clone()
            .or_else(|| handle.workspace_root());
        let file_id = self
            .call(&CreateFile {
                package_id: handle.id().clone(),
                file_name: source.name().to_owned(),
                file_size: layout.size(),
                parts: layout.parts(),
                directory_id: directory_id.clone(),
                upload_type: self.config().upload_type.clone(),
            })
            .await?;
        emit(progress, &TransferEvent::FileIdAssigned(file_id.clone()));

        let passphrase = handle.passphrase();
        let tracker = Tracker::new(layout, progress);
        let job = Job {
            handle,
            file_id: &file_id,
            source,
            passphrase: &passphrase,
            directory_id: directory_id.as_ref(),
            tracker: &tracker,
        };

        match mode {
            UploadMode::S3 => {
                match self.upload_s3(&job).await {
                    Ok(()) => {}
                    Err(e) if self.config().proxy_fallback && is_s3_failure(&e) => {
                        log::warn!("S3 upload failed ({e}); falling back to proxy");
                        emit(
                            progress,
                            &TransferEvent::FellBackToProxy {
                                reason: e.to_string(),
                            },
                        );
                        self.upload_proxy(&job).await?;
                    }
                    Err(e) => return Err(e),
                }
                self.complete_upload(handle, &file_id, directory_id).await?;
            }
            UploadMode::Proxy => self.upload_proxy(&job).await?,
        }

        emit(
            progress,
            &TransferEvent::Completed {
                total_bytes: layout.size(),
            },
        );
        Ok(file_id)
    }

    async fn upload_s3<S: UploadSource + ?Sized>(&self, job: &Job<'_, S>) -> Result<()> {
        let parts = job.tracker.layout.parts();
        let mut next = 1;
        while next <= parts {
            let urls = self
                .call(&GetUploadUrls {
                    package_id: job.handle.id().clone(),
                    file_id: job.file_id.clone(),
                    part: next,
                    force_proxy: false,
                })
                .await?;
            let batch: Vec<PresignedUrl> = urls
                .into_iter()
                .filter(|u| u.part >= next && u.part <= parts && !job.tracker.is_done(u.part))
                .collect();
            let Some(last) = batch.iter().map(|u| u.part).max() else {
                return Err(Error::Protocol(ProtocolError::UnexpectedBody {
                    status: 200,
                    content_type: "application/json".into(),
                    snippet: format!("no upload URLs returned for part {next}"),
                }));
            };
            stream::iter(batch)
                .map(|url| self.upload_part_s3(job, url))
                .buffer_unordered(self.config().concurrency.max(1))
                .try_collect::<Vec<()>>()
                .await?;
            next = last + 1;
        }
        Ok(())
    }

    async fn upload_part_s3<S: UploadSource + ?Sized>(
        &self,
        job: &Job<'_, S>,
        url: PresignedUrl,
    ) -> Result<()> {
        let (encrypted, len) = encrypt_part(job, url.part)?;
        let response = self
            .raw_with_retry(Method::Put, &url.url, &encrypted, |attempt, reason| {
                job.tracker.retry(url.part, attempt, reason);
            })
            .await?;
        if !response.is_success() {
            return Err(Error::Protocol(ProtocolError::Http {
                status: response.status,
                snippet: format!("S3 rejected segment {}", url.part),
            }));
        }
        job.tracker.finish_part(url.part, len);
        Ok(())
    }

    async fn upload_proxy<S: UploadSource + ?Sized>(&self, job: &Job<'_, S>) -> Result<()> {
        let remaining: Vec<u64> = (1..=job.tracker.layout.parts())
            .filter(|p| !job.tracker.is_done(*p))
            .collect();
        stream::iter(remaining)
            .map(|part| self.upload_part_proxy(job, part))
            .buffer_unordered(self.config().concurrency.max(1))
            .try_collect::<Vec<()>>()
            .await?;
        Ok(())
    }

    async fn upload_part_proxy<S: UploadSource + ?Sized>(
        &self,
        job: &Job<'_, S>,
        part: u64,
    ) -> Result<()> {
        let (encrypted, len) = encrypt_part(job, part)?;
        let endpoint = UploadSegment {
            package_id: job.handle.id().clone(),
            file_id: job.file_id.clone(),
            part,
            file_name: job.source.name().to_owned(),
            data: encrypted,
            directory_id: job.directory_id.cloned(),
            upload_type: self.config().upload_type.clone(),
        };
        self.call_retrying_segment(&endpoint, |attempt, reason| {
            job.tracker.retry(part, attempt, reason);
        })
        .await?;
        job.tracker.finish_part(part, len);
        Ok(())
    }

    /// Retry a per-segment request (safe: re-sending a segment overwrites it).
    pub(crate) async fn call_retrying_segment<E: Endpoint + Sync>(
        &self,
        endpoint: &E,
        mut on_retry: impl FnMut(u32, String) + Send,
    ) -> Result<E::Output> {
        let policy = self.config().retry;
        let mut attempt = 1;
        loop {
            match self.call_once(endpoint).await {
                Ok(out) => return Ok(out),
                Err(e) if attempt < policy.max_attempts && e.is_retryable() => {
                    on_retry(attempt, e.to_string());
                    self.sleep(policy.delay(attempt, u64::from(attempt))).await;
                    attempt += 1;
                }
                Err(e) => return Err(e),
            }
        }
    }

    async fn complete_upload(
        &self,
        handle: &PackageHandle,
        file_id: &FileId,
        directory_id: Option<DirectoryId>,
    ) -> Result<()> {
        let endpoint = UploadComplete {
            package_id: handle.id().clone(),
            file_id: file_id.clone(),
            directory_id,
        };
        // S3 may take a moment to make the last part visible.
        let policy = self.config().retry;
        for attempt in 1..=policy.max_attempts.max(1) {
            if self.call(&endpoint).await? {
                return Ok(());
            }
            self.sleep(policy.delay(attempt, u64::from(attempt))).await;
        }
        Err(Error::Api {
            response: sendsafely_models::ApiResponse::Fail,
            message: "server did not confirm upload completion".into(),
            errors: Vec::new(),
        })
    }
}

fn encrypt_part<S: UploadSource + ?Sized>(job: &Job<'_, S>, part: u64) -> Result<(Vec<u8>, u64)> {
    let (offset, len) = job.tracker.layout.range(part);
    let len_usize =
        usize::try_from(len).map_err(|_| Error::invalid("segment too large for this platform"))?;
    let plaintext = job.source.read_at(offset, len_usize)?;
    let encrypted = encrypt_segment(&plaintext, job.passphrase, job.source.name())?;
    Ok((encrypted, len))
}

/// Errors that indicate S3 (not the API or local state) is the problem.
const fn is_s3_failure(error: &Error) -> bool {
    matches!(
        error,
        Error::Transport(_) | Error::Protocol(ProtocolError::Http { .. })
    )
}
