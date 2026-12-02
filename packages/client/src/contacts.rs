//! Contact groups and Dropzone recipients.

use sendsafely_models::{ContactGroup, ContactGroupId, PackageId, UserId};
use sendsafely_protocol::endpoints::dropzone::{
    AddDropzoneRecipient, ListDropzoneRecipients, RemoveDropzoneRecipient,
};
use sendsafely_protocol::endpoints::group::{
    AddContactGroupMember, AddContactGroupToPackage, ContactGroupScope, CreateContactGroup,
    DeleteContactGroup, ListContactGroups, RemoveContactGroupFromPackage, RemoveContactGroupMember,
};
use sendsafely_transport::Transport;

use crate::{Client, Result};

impl<T: Transport> Client<T> {
    /// List contact groups.
    ///
    /// # Errors
    ///
    /// * [`crate::Error`] for API or network failures
    pub async fn contact_groups(&self, scope: ContactGroupScope) -> Result<Vec<ContactGroup>> {
        self.call(&ListContactGroups { scope }).await
    }

    /// Create a contact group.
    ///
    /// # Errors
    ///
    /// * [`crate::Error`] for API or network failures
    pub async fn create_contact_group(
        &self,
        name: &str,
        organization: bool,
    ) -> Result<ContactGroup> {
        self.call_once(&CreateContactGroup {
            name: name.to_owned(),
            organization,
        })
        .await
    }

    /// Delete a contact group.
    ///
    /// # Errors
    ///
    /// * [`crate::Error`] for API or network failures
    pub async fn delete_contact_group(&self, group_id: &ContactGroupId) -> Result<()> {
        self.call(&DeleteContactGroup {
            group_id: group_id.clone(),
        })
        .await
    }

    /// Add a member to a contact group; returns the member's user ID.
    ///
    /// # Errors
    ///
    /// * [`crate::Error`] for API or network failures
    pub async fn add_contact_group_member(
        &self,
        group_id: &ContactGroupId,
        email: &str,
    ) -> Result<UserId> {
        self.call_once(&AddContactGroupMember {
            group_id: group_id.clone(),
            email: email.trim().to_owned(),
        })
        .await
    }

    /// Remove a member from a contact group.
    ///
    /// # Errors
    ///
    /// * [`crate::Error`] for API or network failures
    pub async fn remove_contact_group_member(
        &self,
        group_id: &ContactGroupId,
        user_id: &UserId,
    ) -> Result<()> {
        self.call(&RemoveContactGroupMember {
            group_id: group_id.clone(),
            user_id: user_id.clone(),
        })
        .await
    }

    /// Add a contact group to a package's recipients.
    ///
    /// # Errors
    ///
    /// * [`crate::Error`] for API or network failures
    pub async fn add_contact_group_to_package(
        &self,
        package_id: &PackageId,
        group_id: &ContactGroupId,
    ) -> Result<()> {
        self.call_once(&AddContactGroupToPackage {
            package_id: package_id.clone(),
            group_id: group_id.clone(),
        })
        .await
    }

    /// Remove a contact group from a package.
    ///
    /// # Errors
    ///
    /// * [`crate::Error`] for API or network failures
    pub async fn remove_contact_group_from_package(
        &self,
        package_id: &PackageId,
        group_id: &ContactGroupId,
    ) -> Result<()> {
        self.call(&RemoveContactGroupFromPackage {
            package_id: package_id.clone(),
            group_id: group_id.clone(),
        })
        .await
    }

    /// List the user's Dropzone recipients.
    ///
    /// # Errors
    ///
    /// * [`crate::Error`] for API or network failures
    pub async fn dropzone_recipients(&self) -> Result<Vec<String>> {
        self.call(&ListDropzoneRecipients).await
    }

    /// Add a Dropzone recipient.
    ///
    /// # Errors
    ///
    /// * [`crate::Error`] for API or network failures
    pub async fn add_dropzone_recipient(&self, email: &str) -> Result<()> {
        self.call_once(&AddDropzoneRecipient {
            email: email.trim().to_owned(),
        })
        .await
    }

    /// Remove a Dropzone recipient.
    ///
    /// # Errors
    ///
    /// * [`crate::Error`] for API or network failures
    pub async fn remove_dropzone_recipient(&self, email: &str) -> Result<()> {
        self.call(&RemoveDropzoneRecipient {
            email: email.trim().to_owned(),
        })
        .await
    }
}
