//! Contact groups.

use serde::{Deserialize, Serialize};

use crate::de::{lenient_bool, null_as_empty, null_as_empty_string};
use crate::ids::{ContactGroupId, UserId};

/// A contact group (personal or organization-wide).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ContactGroup {
    /// The group identifier.
    #[serde(alias = "groupId")]
    pub contact_group_id: ContactGroupId,
    /// Display name.
    #[serde(deserialize_with = "null_as_empty_string", alias = "groupName")]
    pub contact_group_name: String,
    /// Whether this is an organization (enterprise) group.
    #[serde(deserialize_with = "lenient_bool")]
    pub contact_group_is_organization_group: bool,
    /// Members.
    #[serde(deserialize_with = "null_as_empty")]
    pub users: Vec<ContactGroupMember>,
}

/// A member of a contact group.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ContactGroupMember {
    /// Member email.
    #[serde(deserialize_with = "null_as_empty_string")]
    pub user_email: String,
    /// Member identifier.
    pub user_id: UserId,
}
