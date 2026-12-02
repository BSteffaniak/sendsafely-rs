//! The `response` status carried in every API envelope.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The `response` field of every SendSafely API envelope.
///
/// Unrecognized values are preserved in [`ApiResponse::Unknown`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ApiResponse {
    /// The request succeeded.
    Success,
    /// Generic failure; see the envelope `message`.
    Fail,
    /// The client SDK version is no longer supported.
    OutdatedVersion,
    /// A quota or size limit was exceeded.
    LimitExceeded,
    /// Guest (non-registered) recipients are prohibited by policy.
    GuestsProhibited,
    /// The caller is not permitted to perform the operation.
    Denied,
    /// The supplied email address is invalid.
    InvalidEmail,
    /// The email address is already present.
    DuplicateEmail,
    /// An approver is required before the package can be sent.
    ApproverRequired,
    /// Credentials were rejected.
    AuthenticationFailed,
    /// The package does not exist or is not visible to the caller.
    UnknownPackage,
    /// The request body failed validation.
    InvalidInput,
    /// The recipient is invalid.
    InvalidRecipient,
    /// The package was finalized but is awaiting approval. This is a success.
    PackageNeedsApproval,
    /// A package password is required.
    PasswordRequired,
    /// Two-factor verification is required (API key generation).
    TwoFaRequired,
    /// The request timed out server-side.
    Timeout,
    /// A value this SDK does not know about.
    Unknown(String),
}

impl ApiResponse {
    /// The wire representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Success => "SUCCESS",
            Self::Fail => "FAIL",
            Self::OutdatedVersion => "OUTDATED_VERSION",
            Self::LimitExceeded => "LIMIT_EXCEEDED",
            Self::GuestsProhibited => "GUESTS_PROHIBITED",
            Self::Denied => "DENIED",
            Self::InvalidEmail => "INVALID_EMAIL",
            Self::DuplicateEmail => "DUPLICATE_EMAIL",
            Self::ApproverRequired => "APPROVER_REQUIRED",
            Self::AuthenticationFailed => "AUTHENTICATION_FAILED",
            Self::UnknownPackage => "UNKNOWN_PACKAGE",
            Self::InvalidInput => "INVALID_INPUT",
            Self::InvalidRecipient => "INVALID_RECIPIENT",
            Self::PackageNeedsApproval => "PACKAGE_NEEDS_APPROVAL",
            Self::PasswordRequired => "PASSWORD_REQUIRED",
            Self::TwoFaRequired => "TWO_FA_REQUIRED",
            Self::Timeout => "TIMEOUT",
            Self::Unknown(s) => s,
        }
    }

    /// Parse a wire value (case-insensitive).
    #[must_use]
    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_uppercase().as_str() {
            "SUCCESS" => Self::Success,
            "FAIL" | "FAILURE" | "ERROR" => Self::Fail,
            "OUTDATED_VERSION" => Self::OutdatedVersion,
            "LIMIT_EXCEEDED" => Self::LimitExceeded,
            "GUESTS_PROHIBITED" => Self::GuestsProhibited,
            "DENIED" => Self::Denied,
            "INVALID_EMAIL" => Self::InvalidEmail,
            "DUPLICATE_EMAIL" => Self::DuplicateEmail,
            "APPROVER_REQUIRED" => Self::ApproverRequired,
            "AUTHENTICATION_FAILED" => Self::AuthenticationFailed,
            "UNKNOWN_PACKAGE" => Self::UnknownPackage,
            "INVALID_INPUT" => Self::InvalidInput,
            "INVALID_RECIPIENT" => Self::InvalidRecipient,
            "PACKAGE_NEEDS_APPROVAL" => Self::PackageNeedsApproval,
            "PASSWORD_REQUIRED" => Self::PasswordRequired,
            "TWO_FA_REQUIRED" => Self::TwoFaRequired,
            "TIMEOUT" => Self::Timeout,
            _ => Self::Unknown(value.to_owned()),
        }
    }

    /// Whether this response represents success. `PACKAGE_NEEDS_APPROVAL`
    /// is a successful finalize that still awaits an approver.
    #[must_use]
    pub const fn is_success(&self) -> bool {
        matches!(self, Self::Success | Self::PackageNeedsApproval)
    }
}

impl fmt::Display for ApiResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for ApiResponse {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ApiResponse {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = crate::de::null_as_empty_string(d)?;
        Ok(Self::parse(&raw))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_and_unknown() {
        assert_eq!(ApiResponse::parse("SUCCESS"), ApiResponse::Success);
        assert_eq!(ApiResponse::parse("success"), ApiResponse::Success);
        assert_eq!(
            ApiResponse::parse("SOMETHING_NEW"),
            ApiResponse::Unknown("SOMETHING_NEW".into())
        );
        assert!(ApiResponse::PackageNeedsApproval.is_success());
        assert!(!ApiResponse::Fail.is_success());
        let r: ApiResponse = serde_json::from_str("\"LIMIT_EXCEEDED\"").unwrap();
        assert_eq!(r, ApiResponse::LimitExceeded);
    }
}
