//! Client configuration.

use std::time::Duration;

/// How file segments are uploaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum UploadMode {
    /// Presigned S3 URLs (the official JS SDK's path), falling back to the
    /// proxy path if S3 is unreachable.
    #[default]
    S3,
    /// Signed multipart upload through the SendSafely API (the Java SDK's
    /// path). Use behind proxies that block S3.
    Proxy,
}

/// Retry behavior for transient failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Total attempts per request (1 = no retries).
    pub max_attempts: u32,
    /// Delay before the first retry; doubles each attempt.
    pub base_delay: Duration,
    /// Upper bound on a single delay.
    pub max_delay: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 5,
            base_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(15),
        }
    }
}

impl RetryPolicy {
    /// No retries.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            max_attempts: 1,
            base_delay: Duration::ZERO,
            max_delay: Duration::ZERO,
        }
    }

    /// The delay before retry number `attempt` (1-based), with ±25% jitter
    /// derived from `seed` so concurrent workers spread out.
    #[must_use]
    pub fn delay(&self, attempt: u32, seed: u64) -> Duration {
        let exp = self
            .base_delay
            .saturating_mul(1u32 << attempt.saturating_sub(1).min(16));
        let capped = exp.min(self.max_delay);
        // Cheap deterministic jitter in [0.75, 1.25).
        let jitter = 0.75
            + f64::from(u32::try_from(seed.wrapping_mul(2_654_435_761) % 1000).unwrap_or(0))
                / 2000.0;
        capped.mul_f64(jitter)
    }
}

/// Tunables for a [`crate::Client`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientConfig {
    /// Upload path.
    pub upload_mode: UploadMode,
    /// Fall back from S3 to the proxy path when S3 fails.
    pub proxy_fallback: bool,
    /// Concurrent segment transfers per file.
    pub concurrency: usize,
    /// Retry policy for requests and segments.
    pub retry: RetryPolicy,
    /// `uploadType` / `api` identifier sent with uploads and downloads.
    pub upload_type: String,
    /// Value for the `ss-client-version` header (e.g. `my-app/1.2`).
    pub client_version: Option<String>,
    /// Value for the `ss-request-api` header, if the server requires one.
    pub request_api: Option<String>,
    /// Page size for list endpoints.
    pub page_size: u64,
    /// Under OAuth, attempt trusted-device operations and let the server
    /// decide (`true`), or refuse them up front (`false`).
    pub oauth_trusted_device: bool,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            upload_mode: UploadMode::default(),
            proxy_fallback: true,
            concurrency: 3,
            retry: RetryPolicy::default(),
            upload_type: sendsafely_protocol::DEFAULT_UPLOAD_TYPE.to_owned(),
            client_version: None,
            request_api: None,
            page_size: 100,
            oauth_trusted_device: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_and_caps() {
        let p = RetryPolicy::default();
        let d1 = p.delay(1, 0);
        let d3 = p.delay(3, 0);
        assert!(d3 > d1);
        assert!(p.delay(20, 7) <= p.max_delay.mul_f64(1.25));
        assert!(d1 >= Duration::from_millis(375) && d1 < Duration::from_millis(625));
    }
}
