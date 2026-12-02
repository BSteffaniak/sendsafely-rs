//! Transfer progress events.

use std::sync::Arc;

use sendsafely_models::FileId;

/// A progress event for one file transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransferEvent {
    /// The transfer is planned.
    Started {
        /// File name.
        file_name: String,
        /// Plaintext bytes to transfer.
        total_bytes: u64,
        /// Number of segments.
        parts: u64,
    },
    /// The server assigned a file ID (uploads).
    FileIdAssigned(FileId),
    /// A segment finished.
    Progress {
        /// Plaintext bytes transferred so far.
        bytes_done: u64,
        /// Total plaintext bytes.
        total_bytes: u64,
        /// Segments finished so far.
        parts_done: u64,
        /// Total segments.
        parts: u64,
    },
    /// A segment request is being retried.
    Retrying {
        /// Segment number.
        part: u64,
        /// Attempt that failed (1-based).
        attempt: u32,
        /// Why.
        reason: String,
    },
    /// S3 failed; continuing through the SendSafely proxy.
    FellBackToProxy {
        /// Why.
        reason: String,
    },
    /// The transfer completed.
    Completed {
        /// Plaintext bytes transferred.
        total_bytes: u64,
    },
}

/// A progress callback. Called from whatever task drives the transfer; keep
/// it cheap (e.g. send into a channel).
pub type ProgressFn = Arc<dyn Fn(&TransferEvent) + Send + Sync>;

pub fn emit(progress: Option<&ProgressFn>, event: &TransferEvent) {
    if let Some(f) = progress {
        f(event);
    }
}
