//! Contact group endpoints.

use sendsafely_models::{ContactGroup, ContactGroupId, PackageId, UserId};
use serde_json::json;

use super::endpoint;
use crate::{Method, RequestBody, seg};

/// Which contact groups to list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ContactGroupScope {
    /// The user's personal groups (`/user/groups/`).
    User,
    /// Organization-wide groups (`/enterprise/groups/`).
    Organization,
}

/// `GET /user/groups/` or `/enterprise/groups/`.
#[derive(Debug, Clone)]
pub struct ListContactGroups {
    /// Which groups.
    pub scope: ContactGroupScope,
}

endpoint!(ListContactGroups => Vec<ContactGroup>, Method::Get,
    |s| match s.scope {
        ContactGroupScope::User => "/user/groups/".to_owned(),
        ContactGroupScope::Organization => "/enterprise/groups/".to_owned(),
    },
    decode: |_s, env| Ok(env.field::<Option<Vec<ContactGroup>>>("contactGroups", "contact groups")?.unwrap_or_default()));

/// `PUT /group/` — create a contact group. Returns the new group (without members).
#[derive(Debug, Clone)]
pub struct CreateContactGroup {
    /// Group name.
    pub name: String,
    /// Create an organization-wide group (admins).
    pub organization: bool,
}

endpoint!(CreateContactGroup => ContactGroup, Method::Put, |_s| "/group/".to_owned(),
    body: |s| RequestBody::json(&json!({ "groupName": s.name, "isEnterpriseGroup": s.organization })),
    decode: |_s, env| env.parse_as("contact group"));

/// `DELETE /group/{groupId}/` — delete a contact group.
#[derive(Debug, Clone)]
pub struct DeleteContactGroup {
    /// The group.
    pub group_id: ContactGroupId,
}

endpoint!(DeleteContactGroup => (), Method::Delete,
    |s| format!("/group/{}/", seg(s.group_id.as_str())),
    decode: |_s, env| Ok(()));

/// `PUT /group/{groupId}/user/` — add a member. Returns the member's user ID.
#[derive(Debug, Clone)]
pub struct AddContactGroupMember {
    /// The group.
    pub group_id: ContactGroupId,
    /// Member email.
    pub email: String,
}

endpoint!(AddContactGroupMember => UserId, Method::Put,
    |s| format!("/group/{}/user/", seg(s.group_id.as_str())),
    body: |s| RequestBody::json(&json!({ "userEmail": s.email })),
    decode: |_s, env| Ok(UserId::new(env.string_or_message("userId"))));

/// `DELETE /group/{groupId}/{userId}/` — remove a member.
#[derive(Debug, Clone)]
pub struct RemoveContactGroupMember {
    /// The group.
    pub group_id: ContactGroupId,
    /// The member.
    pub user_id: UserId,
}

endpoint!(RemoveContactGroupMember => (), Method::Delete,
    |s| format!("/group/{}/{}/", seg(s.group_id.as_str()), seg(s.user_id.as_str())),
    decode: |_s, env| Ok(()));

/// `PUT /package/{id}/group/{groupId}/` — add a contact group to a package.
#[derive(Debug, Clone)]
pub struct AddContactGroupToPackage {
    /// The package.
    pub package_id: PackageId,
    /// The group.
    pub group_id: ContactGroupId,
}

endpoint!(AddContactGroupToPackage => (), Method::Put,
    |s| format!("/package/{}/group/{}/", seg(s.package_id.as_str()), seg(s.group_id.as_str())),
    decode: |_s, env| Ok(()));

/// `DELETE /package/{id}/group/{groupId}/` — remove a contact group from a package.
#[derive(Debug, Clone)]
pub struct RemoveContactGroupFromPackage {
    /// The package.
    pub package_id: PackageId,
    /// The group.
    pub group_id: ContactGroupId,
}

endpoint!(RemoveContactGroupFromPackage => (), Method::Delete,
    |s| format!("/package/{}/group/{}/", seg(s.package_id.as_str()), seg(s.group_id.as_str())),
    decode: |_s, env| Ok(()));
