//! Recipients.

use sendsafely_models::{CountryCode, PackageId, Recipient, RecipientId};
use sendsafely_protocol::endpoints::recipient::{
    AddRecipient, AddRecipients, AddRecipientsOutcome, GetRecipient, RemoveRecipient,
    UpdateRecipientPhone, UpdateRecipientRole,
};
use sendsafely_transport::Transport;

use crate::{Client, PackageHandle, Result};

impl<T: Transport> Client<T> {
    /// Add a recipient. If the recipient has trusted devices, the keycode is
    /// encrypted to them right away (best effort; finalize syncs again).
    ///
    /// # Errors
    ///
    /// * [`crate::Error::Api`] e.g. `INVALID_EMAIL`, `GUESTS_PROHIBITED`
    pub async fn add_recipient(&self, handle: &PackageHandle, email: &str) -> Result<Recipient> {
        let recipient = self
            .call_once(&AddRecipient {
                package_id: handle.id().clone(),
                email: email.trim().to_owned(),
            })
            .await?;
        self.sync_new_recipient(handle, &recipient).await;
        Ok(recipient)
    }

    /// Add several recipients in one request. Per-recipient failures are
    /// reported in the outcome rather than as an error.
    ///
    /// # Errors
    ///
    /// * [`crate::Error`] if the request as a whole fails
    pub async fn add_recipients(
        &self,
        handle: &PackageHandle,
        emails: &[String],
    ) -> Result<AddRecipientsOutcome> {
        let outcome = self
            .call_once(&AddRecipients {
                package_id: handle.id().clone(),
                emails: emails.iter().map(|e| e.trim().to_owned()).collect(),
            })
            .await?;
        for r in outcome
            .recipients
            .iter()
            .filter(|r| r.response.is_success())
        {
            self.sync_new_recipient(handle, &r.recipient).await;
        }
        Ok(outcome)
    }

    async fn sync_new_recipient(&self, handle: &PackageHandle, recipient: &Recipient) {
        if self.is_oauth() || !recipient.check_for_public_keys || recipient.recipient_id.is_empty()
        {
            return;
        }
        if let Err(e) = self
            .sync_keycode_to_recipient(handle, &recipient.recipient_id)
            .await
        {
            log::debug!("recipient keycode sync deferred to finalize: {e}");
        }
    }

    /// Fetch one recipient.
    ///
    /// # Errors
    ///
    /// * [`crate::Error`] for API or network failures
    pub async fn recipient(
        &self,
        package_id: &PackageId,
        recipient_id: &RecipientId,
    ) -> Result<Recipient> {
        self.call(&GetRecipient {
            package_id: package_id.clone(),
            recipient_id: recipient_id.clone(),
        })
        .await
    }

    /// Require SMS verification for a recipient.
    ///
    /// `country` is an ISO alpha-2 code; numbers starting with `+` are sent
    /// with `OTHER` automatically.
    ///
    /// # Errors
    ///
    /// * [`crate::Error`] for API or network failures
    pub async fn set_recipient_phone(
        &self,
        package_id: &PackageId,
        recipient_id: &RecipientId,
        phone_number: &str,
        country: &str,
    ) -> Result<()> {
        self.call_once(&UpdateRecipientPhone {
            package_id: package_id.clone(),
            recipient_id: recipient_id.clone(),
            phone_number: phone_number.trim().to_owned(),
            country_code: CountryCode::for_number(phone_number, country),
        })
        .await
    }

    /// Set a workspace member's role.
    ///
    /// # Errors
    ///
    /// * [`crate::Error`] for API or network failures
    pub async fn set_recipient_role(
        &self,
        package_id: &PackageId,
        recipient_id: &RecipientId,
        role: &str,
    ) -> Result<()> {
        self.call_once(&UpdateRecipientRole {
            package_id: package_id.clone(),
            recipient_id: recipient_id.clone(),
            role_name: role.to_owned(),
        })
        .await
    }

    /// Remove a recipient.
    ///
    /// # Errors
    ///
    /// * [`crate::Error`] for API or network failures
    pub async fn remove_recipient(
        &self,
        package_id: &PackageId,
        recipient_id: &RecipientId,
    ) -> Result<()> {
        self.call(&RemoveRecipient {
            package_id: package_id.clone(),
            recipient_id: recipient_id.clone(),
        })
        .await
    }
}
