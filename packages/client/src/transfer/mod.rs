//! Encrypted file transfer: segment layout, sources, sinks, progress, and
//! the upload/download engines.
//!
//! Each file is split into segments; each segment is encrypted as an
//! independent OpenPGP message and uploaded to its own URL. Downloads fetch
//! and decrypt segments (concurrently, but written in order).

mod download;
mod layout;
mod progress;
mod sink;
mod source;
mod upload;

pub use download::DownloadOptions;
pub use layout::{PROXY_SEGMENT_SIZE, S3_FIRST_SEGMENT_SIZE, S3_SEGMENT_SIZE, SegmentLayout};
pub use progress::{ProgressFn, TransferEvent};
pub use sink::{DownloadSink, FileSink, VecSink, sanitize_file_name};
pub use source::{BytesSource, FileSource, UploadSource};
pub use upload::UploadOptions;

/// Maximum presigned URLs the server returns per request.
pub(crate) const URL_BATCH: u64 = 25;
