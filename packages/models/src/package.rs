//! Packages, package listings, and activity.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};
use zeroize::Zeroizing;

use crate::contact::ContactGroup;
use crate::de::{lenient_bool, lenient_i64, lenient_u64, null_as_empty, null_as_empty_string};
use crate::directory::DirectorySummary;
use crate::file::FileInfo;
use crate::ids::{DirectoryId, PackageCode, PackageId, UserId};
use crate::recipient::Recipient;
use crate::state::PackageState;

/// The per-package server secret.
///
/// Half of the encryption passphrase (`serverSecret + keyCode`). It is
/// zeroized on drop, redacted from `Debug`, and never serialized.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ServerSecret(Zeroizing<String>);

impl ServerSecret {
    /// Wrap a raw server secret.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// Expose the raw value. Handle with care.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Whether the secret is absent.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for ServerSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_empty() {
            "ServerSecret(<empty>)"
        } else {
            "ServerSecret(<redacted>)"
        })
    }
}

impl Serialize for ServerSecret {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_none()
    }
}

impl<'de> Deserialize<'de> for ServerSecret {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        null_as_empty_string(d).map(Self::new)
    }
}

/// Full package information (`GET /package/{id}/`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
#[allow(clippy::struct_excessive_bools)] // mirrors independent server flags
pub struct Package {
    /// The package identifier.
    pub package_id: PackageId,
    /// The public package code.
    pub package_code: PackageCode,
    /// The server half of the encryption passphrase.
    pub server_secret: ServerSecret,
    /// Owner display name/email.
    #[serde(deserialize_with = "null_as_empty_string")]
    pub package_user_name: String,
    /// Owner identifier.
    pub package_user_id: UserId,
    /// Sender email (received packages).
    #[serde(deserialize_with = "null_as_empty_string")]
    pub package_sender: String,
    /// Recipients.
    #[serde(deserialize_with = "null_as_empty")]
    pub recipients: Vec<Recipient>,
    /// Contact groups attached to the package.
    #[serde(deserialize_with = "null_as_empty")]
    pub contact_groups: Vec<ContactGroup>,
    /// Files.
    #[serde(deserialize_with = "null_as_empty")]
    pub files: Vec<FileInfo>,
    /// Top-level directories (workspaces).
    #[serde(deserialize_with = "null_as_empty")]
    pub directories: Vec<DirectorySummary>,
    /// Approver emails.
    #[serde(deserialize_with = "null_as_empty")]
    pub approver_list: Vec<String>,
    /// Whether the package awaits approval.
    #[serde(deserialize_with = "lenient_bool")]
    pub needs_approval: bool,
    /// Lifecycle state.
    pub state: PackageState,
    /// Remaining life in days (0 = no expiration).
    #[serde(deserialize_with = "lenient_i64")]
    pub life: i64,
    /// Free-form description.
    #[serde(deserialize_with = "null_as_empty_string")]
    pub description: String,
    /// Label (workspace name).
    #[serde(deserialize_with = "null_as_empty_string")]
    pub label: String,
    /// Whether this is a workspace (virtual data room).
    #[serde(rename = "isVDR", alias = "isVdr", deserialize_with = "lenient_bool")]
    pub is_workspace: bool,
    /// Root directory identifier (every package has one).
    pub root_directory_id: DirectoryId,
    /// Raw creation timestamp.
    #[serde(deserialize_with = "null_as_empty_string")]
    pub package_timestamp: String,
    /// Parent package identifier (replies).
    pub package_parent_id: PackageId,
    /// Whether recipients may reply to all.
    #[serde(deserialize_with = "lenient_bool")]
    pub allow_reply_all: bool,
    /// Whether the package contains a secure message.
    #[serde(deserialize_with = "lenient_bool")]
    pub package_contains_message: bool,
}

/// A package as it appears in list endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PackageSummary {
    /// The package identifier.
    pub package_id: PackageId,
    /// The public package code.
    pub package_code: PackageCode,
    /// The server half of the encryption passphrase.
    pub server_secret: ServerSecret,
    /// Recipient emails.
    #[serde(deserialize_with = "lenient_string_list")]
    pub recipients: Vec<String>,
    /// Contact group names.
    #[serde(deserialize_with = "lenient_string_list")]
    pub contact_groups: Vec<String>,
    /// Files.
    #[serde(deserialize_with = "null_as_empty")]
    pub files: Vec<FileInfo>,
    /// File names.
    #[serde(deserialize_with = "lenient_string_list")]
    pub filenames: Vec<String>,
    /// Approver emails.
    #[serde(deserialize_with = "lenient_string_list")]
    pub approver_list: Vec<String>,
    /// Whether the package awaits approval.
    #[serde(deserialize_with = "lenient_bool")]
    pub needs_approval: bool,
    /// Lifecycle state (symbolic).
    pub state: PackageState,
    /// Lifecycle state (numeric), when sent separately.
    #[serde(deserialize_with = "lenient_opt_state")]
    pub package_state: Option<PackageState>,
    /// Remaining life in days.
    #[serde(deserialize_with = "lenient_i64")]
    pub life: i64,
    /// Label.
    #[serde(deserialize_with = "null_as_empty_string", alias = "label")]
    pub package_label: String,
    /// Whether this is a workspace.
    #[serde(alias = "isVDR", deserialize_with = "lenient_bool")]
    pub package_is_vdr: bool,
    /// Owner display name/email.
    #[serde(deserialize_with = "null_as_empty_string")]
    pub package_user_name: String,
    /// Sender (received packages).
    #[serde(deserialize_with = "null_as_empty_string")]
    pub package_sender: String,
    /// Raw last-update timestamp.
    #[serde(deserialize_with = "null_as_empty_string")]
    pub package_update_timestamp: String,
    /// Parent package identifier.
    pub package_parent_id: PackageId,
    /// Whether the package contains a secure message.
    #[serde(deserialize_with = "lenient_bool")]
    pub package_contains_message: bool,
}

impl PackageSummary {
    /// The effective state, preferring the symbolic field.
    #[must_use]
    pub const fn effective_state(&self) -> &PackageState {
        match (&self.state, &self.package_state) {
            (PackageState::InProgress, Some(numeric)) => numeric,
            (state, _) => state,
        }
    }

    /// File names, from `filenames` or derived from `files`.
    #[must_use]
    pub fn file_names(&self) -> Vec<&str> {
        if self.filenames.is_empty() {
            self.files.iter().map(|f| f.file_name.as_str()).collect()
        } else {
            self.filenames.iter().map(String::as_str).collect()
        }
    }
}

/// Accept `["a","b"]`, `[{"email":"a"}]`, a comma-separated string, or null.
fn lenient_string_list<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    let value = Option::<serde_json::Value>::deserialize(d)?;
    Ok(match value {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(serde_json::Value::String(s)) => s
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
        Some(serde_json::Value::Array(items)) => items
            .into_iter()
            .filter_map(|item| match item {
                serde_json::Value::String(s) => Some(s),
                serde_json::Value::Object(map) => ["email", "name", "contactGroupName", "fileName"]
                    .iter()
                    .find_map(|k| map.get(*k).and_then(|v| v.as_str()).map(str::to_owned)),
                serde_json::Value::Null => None,
                other => Some(other.to_string()),
            })
            .collect(),
        Some(other) => vec![other.to_string()],
    })
}

fn lenient_opt_state<'de, D: Deserializer<'de>>(d: D) -> Result<Option<PackageState>, D::Error> {
    let value = Option::<serde_json::Value>::deserialize(d)?;
    Ok(match value {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => Some(PackageState::deserialize(v).map_err(serde::de::Error::custom)?),
    })
}

/// Pagination metadata returned by paged list endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Pagination {
    /// Index of the first row in this page.
    #[serde(deserialize_with = "lenient_u64")]
    pub row_index: u64,
    /// Rows per page.
    #[serde(deserialize_with = "lenient_u64")]
    pub page_size: u64,
    /// Total rows, when known.
    #[serde(
        deserialize_with = "lenient_u64",
        alias = "totalCount",
        alias = "dataCount"
    )]
    pub total: u64,
}

/// A page of packages.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PackageList {
    /// Packages in this page.
    #[serde(deserialize_with = "null_as_empty")]
    pub packages: Vec<PackageSummary>,
    /// Pagination metadata, when the endpoint is paged.
    pub pagination: Option<Pagination>,
    /// Whether the result set was capped (organization search).
    #[serde(deserialize_with = "lenient_bool")]
    pub capped: bool,
}

/// One entry of a workspace activity log.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ActivityLogEntry {
    /// Action performed.
    #[serde(deserialize_with = "null_as_empty_string", alias = "activity")]
    pub action: String,
    /// Raw timestamp.
    #[serde(deserialize_with = "null_as_empty_string", alias = "timeStamp")]
    pub timestamp: String,
    /// Acting user's email.
    #[serde(
        deserialize_with = "null_as_empty_string",
        alias = "userEmail",
        alias = "email"
    )]
    pub user: String,
    /// Source IP address.
    #[serde(deserialize_with = "null_as_empty_string")]
    pub ip_address: String,
    /// Human-readable description.
    #[serde(deserialize_with = "null_as_empty_string")]
    pub description: String,
    /// Any additional fields the server returned.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// A package in a recipient's history.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RecipientHistoryEntry {
    /// The package identifier.
    pub package_id: PackageId,
    /// Raw timestamp.
    #[serde(
        deserialize_with = "null_as_empty_string",
        alias = "packageUpdateTimestamp"
    )]
    pub timestamp: String,
    /// Package state.
    pub state: PackageState,
    /// File names.
    #[serde(deserialize_with = "lenient_string_list")]
    pub filenames: Vec<String>,
    /// Any additional fields the server returned.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_parses_and_redacts_secret() {
        let p: Package = serde_json::from_str(
            r#"{"packageId":"P1","packageCode":"code","serverSecret":"ss","state":"PACKAGE_STATE_IN_PROGRESS",
                "life":"14","isVDR":false,"rootDirectoryId":"root","recipients":null,
                "files":[{"fileId":"f","fileName":"a","fileSize":"3","parts":1}]}"#,
        )
        .unwrap();
        assert_eq!(p.server_secret.expose(), "ss");
        assert_eq!(p.life, 14);
        assert!(!format!("{p:?}").contains("\"ss\""));
        let json = serde_json::to_string(&p).unwrap();
        assert!(json.contains("\"serverSecret\":null"));
    }

    #[test]
    fn summary_lenient_lists_and_state() {
        let s: PackageSummary = serde_json::from_str(
            r#"{"packageId":"P1","recipients":[{"email":"a@b"}, "c@d"],"filenames":"x.pdf, y.pdf",
                "packageState":3}"#,
        )
        .unwrap();
        assert_eq!(s.recipients, vec!["a@b", "c@d"]);
        assert_eq!(s.file_names(), vec!["x.pdf", "y.pdf"]);
        assert!(s.effective_state().is_active());
    }
}
