//! How a file is split into segments.

use crate::UploadMode;

/// S3 segment size (2.5 MiB), as used by the official JavaScript SDK.
pub const S3_SEGMENT_SIZE: u64 = 2_621_440;
/// The first S3 segment is a quarter of the normal size, so small files
/// finish in a single request.
pub const S3_FIRST_SEGMENT_SIZE: u64 = S3_SEGMENT_SIZE / 4;
/// Proxy segment size (10 MiB), as used by the official Java SDK.
pub const PROXY_SEGMENT_SIZE: u64 = 10_485_760;

/// The segment plan for a file of a given size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegmentLayout {
    size: u64,
    first: u64,
    rest: u64,
}

impl SegmentLayout {
    /// The layout for an upload mode.
    #[must_use]
    pub const fn for_mode(mode: UploadMode, size: u64) -> Self {
        match mode {
            UploadMode::S3 => Self {
                size,
                first: S3_FIRST_SEGMENT_SIZE,
                rest: S3_SEGMENT_SIZE,
            },
            UploadMode::Proxy => Self {
                size,
                first: PROXY_SEGMENT_SIZE,
                rest: PROXY_SEGMENT_SIZE,
            },
        }
    }

    /// Total plaintext size.
    #[must_use]
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// Number of segments (at least 1, even for empty files).
    #[must_use]
    pub const fn parts(&self) -> u64 {
        if self.size <= self.first {
            1
        } else {
            1 + (self.size - self.first).div_ceil(self.rest)
        }
    }

    /// `(offset, length)` of a 1-based segment.
    #[must_use]
    pub fn range(&self, part: u64) -> (u64, u64) {
        if part <= 1 {
            return (0, self.size.min(self.first));
        }
        let offset = self.first + (part - 2) * self.rest;
        (offset, self.rest.min(self.size.saturating_sub(offset)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s3_layout_matches_js_sdk() {
        let l = SegmentLayout::for_mode(UploadMode::S3, 0);
        assert_eq!(l.parts(), 1);
        assert_eq!(l.range(1), (0, 0));

        let l = SegmentLayout::for_mode(UploadMode::S3, 655_360);
        assert_eq!(l.parts(), 1);

        let l = SegmentLayout::for_mode(UploadMode::S3, 655_361);
        assert_eq!(l.parts(), 2);
        assert_eq!(l.range(2), (655_360, 1));

        let size = 655_360 + 2 * 2_621_440 + 10;
        let l = SegmentLayout::for_mode(UploadMode::S3, size);
        assert_eq!(l.parts(), 4);
        let total: u64 = (1..=l.parts()).map(|p| l.range(p).1).sum();
        assert_eq!(total, size);
        assert_eq!(l.range(4), (655_360 + 2 * 2_621_440, 10));
    }

    #[test]
    fn proxy_layout_matches_java_sdk() {
        let l = SegmentLayout::for_mode(UploadMode::Proxy, 25 * 1024 * 1024);
        assert_eq!(l.parts(), 3);
        assert_eq!(l.range(3), (2 * PROXY_SEGMENT_SIZE, 5 * 1024 * 1024));
    }
}
