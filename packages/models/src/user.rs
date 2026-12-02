//! The authenticated user.

use serde::{Deserialize, Serialize};

use crate::de::{lenient_bool, null_as_empty_string};
use crate::ids::UserId;

/// Information about the authenticated user.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UserInfo {
    /// User identifier, when provided.
    #[serde(alias = "userId")]
    pub id: UserId,
    /// Email address.
    #[serde(deserialize_with = "null_as_empty_string")]
    pub email: String,
    /// Client key (used by browser-side features).
    #[serde(deserialize_with = "null_as_empty_string")]
    pub client_key: String,
    /// First name.
    #[serde(deserialize_with = "null_as_empty_string")]
    pub first_name: String,
    /// Last name.
    #[serde(deserialize_with = "null_as_empty_string")]
    pub last_name: String,
    /// Whether the user is enrolled in beta features.
    #[serde(deserialize_with = "lenient_bool")]
    pub beta_user: bool,
    /// Whether the user is an organization administrator.
    #[serde(deserialize_with = "lenient_bool")]
    pub admin_user: bool,
}

impl UserInfo {
    /// `"First Last"`, falling back to the email address.
    #[must_use]
    pub fn display_name(&self) -> String {
        let name = format!("{} {}", self.first_name.trim(), self.last_name.trim());
        let name = name.trim();
        if name.is_empty() {
            self.email.clone()
        } else {
            name.to_owned()
        }
    }
}
