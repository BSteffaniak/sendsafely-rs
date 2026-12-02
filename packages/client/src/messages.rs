//! Secure messages.

use sendsafely_crypto::{decrypt_message, encrypt_message};
use sendsafely_protocol::endpoints::message::{AddMessage, GetMessage};
use sendsafely_transport::Transport;

use crate::{Client, PackageHandle, Result};

impl<T: Transport> Client<T> {
    /// Encrypt and attach a secure message to a package.
    ///
    /// # Errors
    ///
    /// * [`crate::Error`] for crypto, API, or network failures
    pub async fn add_message(&self, handle: &PackageHandle, message: &str) -> Result<()> {
        let encrypted = encrypt_message(message, &handle.passphrase())?;
        self.call_once(&AddMessage {
            package_id: handle.id().clone(),
            encrypted_message: encrypted,
            upload_type: self.config().upload_type.clone(),
        })
        .await
    }

    /// Fetch and decrypt the package's secure message (`None` if it has none).
    ///
    /// # Errors
    ///
    /// * [`crate::Error::Crypto`] if decryption fails (wrong keycode)
    /// * [`crate::Error`] for API or network failures
    pub async fn read_message(&self, handle: &PackageHandle) -> Result<Option<String>> {
        let encrypted = self
            .call(&GetMessage {
                package_id: handle.id().clone(),
                checksum: handle.checksum(),
            })
            .await?;
        if encrypted.trim().is_empty() {
            return Ok(None);
        }
        Ok(Some(decrypt_message(&encrypted, &handle.passphrase())?))
    }
}
