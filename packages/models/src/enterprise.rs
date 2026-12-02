//! Organization (enterprise) settings.

use serde::{Deserialize, Serialize};

use crate::de::{lenient_bool, null_as_empty_string};

/// Organization settings visible to the authenticated user.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct EnterpriseInfo {
    /// The organization's SendSafely host.
    #[serde(deserialize_with = "null_as_empty_string")]
    pub host: String,
    /// Display name of the organization's portal.
    #[serde(deserialize_with = "null_as_empty_string")]
    pub system_name: String,
    /// Whether Outlook beta features are enabled.
    #[serde(deserialize_with = "lenient_bool")]
    pub outlook_beta: bool,
    /// Whether undisclosed (BCC-style) recipients are allowed.
    #[serde(deserialize_with = "lenient_bool")]
    pub allow_undisclosed_recipients: bool,
    /// Brand header color (hex).
    #[serde(deserialize_with = "null_as_empty_string")]
    pub header_color: String,
    /// Brand link color (hex).
    #[serde(deserialize_with = "null_as_empty_string")]
    pub link_color: String,
    /// Whether secure messages are enabled.
    #[serde(deserialize_with = "lenient_bool")]
    pub message_encryption: bool,
}
