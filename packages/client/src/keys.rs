//! Trusted devices and keycode distribution.

use std::fmt;

use sendsafely_crypto::{DeviceKeyPair, Keycode, encrypt_keycode_for};
use sendsafely_models::{PackageId, PublicKeyId, PublicKeyInfo, RecipientId};
use sendsafely_protocol::endpoints::keys::{
    AddPublicKey, GetEncryptedKeycode, GetPackagePublicKeys, GetRecipientPublicKeys,
    RevokePublicKey, UploadEncryptedKeycode,
};
use sendsafely_transport::Transport;

use crate::{Client, PackageHandle, Result};

/// A registered trusted device: its key ID on the server and its key pair.
#[derive(Clone)]
pub struct DeviceKey {
    /// The server-side key ID.
    pub public_key_id: PublicKeyId,
    /// The local key pair (private key must live in a secret store).
    pub keypair: DeviceKeyPair,
}

impl fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceKey")
            .field("public_key_id", &self.public_key_id)
            .field("keypair", &self.keypair)
            .finish()
    }
}

/// The result of registering a new trusted device.
#[derive(Debug, Clone)]
pub struct RegisteredDevice {
    /// The device key (persist `keypair.expose_private_armored()` securely).
    pub key: DeviceKey,
    /// Server-side information about the key.
    pub info: PublicKeyInfo,
}

impl<T: Transport> Client<T> {
    /// Generate a key pair and register it as a trusted device.
    ///
    /// RSA generation is CPU-bound (≈ a second); call this off the UI thread.
    ///
    /// # Errors
    ///
    /// * [`crate::Error::UnsupportedWithOAuth`] with OAuth credentials
    /// * [`crate::Error::Crypto`] if key generation fails
    pub async fn register_device(&self, description: &str) -> Result<RegisteredDevice> {
        self.require_keycode_access("registering a trusted device")?;
        let keypair = DeviceKeyPair::generate()?;
        self.register_existing_device(keypair, description).await
    }

    /// Register an existing key pair as a trusted device.
    ///
    /// # Errors
    ///
    /// * [`crate::Error::UnsupportedWithOAuth`] with OAuth credentials
    pub async fn register_existing_device(
        &self,
        keypair: DeviceKeyPair,
        description: &str,
    ) -> Result<RegisteredDevice> {
        self.require_keycode_access("registering a trusted device")?;
        let info = self.device_result(
            "registering a trusted device",
            self.call_once(&AddPublicKey {
                public_key: keypair.public_armored().to_owned(),
                description: description.to_owned(),
            })
            .await,
        )?;
        Ok(RegisteredDevice {
            key: DeviceKey {
                public_key_id: info.id.clone(),
                keypair,
            },
            info,
        })
    }

    /// Revoke a trusted device key.
    ///
    /// # Errors
    ///
    /// * [`crate::Error`] for API or network failures
    pub async fn revoke_device(&self, public_key_id: &PublicKeyId) -> Result<()> {
        self.call(&RevokePublicKey {
            public_key_id: public_key_id.clone(),
        })
        .await
    }

    /// Encrypt the package keycode to every trusted-device key the server
    /// lists for the package. Returns how many keys received it.
    ///
    /// # Errors
    ///
    /// * [`crate::Error::UnsupportedWithOAuth`] with OAuth credentials
    /// * [`crate::Error::Crypto`] if a listed public key is unusable
    pub async fn sync_keycode(&self, handle: &PackageHandle) -> Result<usize> {
        self.require_keycode_access("keycode sync")?;
        let result = async {
            let keys = self
                .call(&GetPackagePublicKeys {
                    package_id: handle.id().clone(),
                })
                .await?;
            self.upload_keycode_to(handle, &keys).await
        }
        .await;
        self.device_result("keycode sync", result)
    }

    /// Encrypt the package keycode to one recipient's trusted devices.
    ///
    /// # Errors
    ///
    /// * [`crate::Error::UnsupportedWithOAuth`] with OAuth credentials
    pub async fn sync_keycode_to_recipient(
        &self,
        handle: &PackageHandle,
        recipient_id: &RecipientId,
    ) -> Result<usize> {
        self.require_keycode_access("keycode sync")?;
        let result = async {
            let keys = self
                .call(&GetRecipientPublicKeys {
                    package_id: handle.id().clone(),
                    recipient_id: recipient_id.clone(),
                })
                .await?;
            self.upload_keycode_to(handle, &keys).await
        }
        .await;
        self.device_result("keycode sync", result)
    }

    async fn upload_keycode_to(
        &self,
        handle: &PackageHandle,
        keys: &[PublicKeyInfo],
    ) -> Result<usize> {
        let mut count = 0;
        for key in keys
            .iter()
            .filter(|k| !k.key.trim().is_empty() && !k.id.is_empty())
        {
            let encrypted = encrypt_keycode_for(&key.key, handle.keycode())?;
            self.call(&UploadEncryptedKeycode {
                package_id: handle.id().clone(),
                public_key_id: key.id.clone(),
                encrypted_keycode: encrypted,
            })
            .await?;
            count += 1;
        }
        Ok(count)
    }

    /// Recover a package keycode with a trusted-device key (no link needed).
    ///
    /// # Errors
    ///
    /// * [`crate::Error::Api`] if no keycode was shared with this device
    /// * [`crate::Error::Crypto`] if it cannot be decrypted
    pub async fn keycode_from_device(
        &self,
        package_id: &PackageId,
        device: &DeviceKey,
    ) -> Result<Keycode> {
        self.require_keycode_access("trusted-device keycode recovery")?;
        let armored = self.device_result(
            "trusted-device keycode recovery",
            self.call(&GetEncryptedKeycode {
                package_id: package_id.clone(),
                public_key_id: device.public_key_id.clone(),
            })
            .await,
        )?;
        Ok(device.keypair.decrypt_keycode(&armored)?)
    }

    /// Open a package using a trusted-device key to recover its keycode.
    ///
    /// # Errors
    ///
    /// * See [`Client::keycode_from_device`]
    pub async fn open_with_device(
        &self,
        package_id: &PackageId,
        device: &DeviceKey,
    ) -> Result<PackageHandle> {
        let package = self.package_info(package_id.as_str()).await?;
        let keycode = self
            .keycode_from_device(&package.package_id, device)
            .await?;
        Ok(PackageHandle::new(package, keycode))
    }
}
