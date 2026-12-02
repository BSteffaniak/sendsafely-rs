//! Trusted-device key pairs and keycode encryption.
//!
//! A trusted device registers an RSA public key with SendSafely. When a
//! package is finalized, the sender encrypts the keycode to every registered
//! key of every recipient (and to their own), so those devices can later
//! recover the keycode without the secure link.

use std::fmt;

use pgp::composed::{
    ArmorOptions, Deserializable as _, EncryptionCaps, KeyType, Message, MessageBuilder,
    SecretKeyParamsBuilder, SignedPublicKey, SignedSecretKey, SubkeyParamsBuilder,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::types::{CompressionAlgorithm, KeyDetails as _, Password};
use smallvec_shim::smallvec;
use zeroize::Zeroizing;

use crate::pgp_ops::MESSAGE_LITERAL_NAME;
use crate::{CryptoError, Keycode};

/// User ID placed on generated device keys (as the official SDKs do).
const DEVICE_USER_ID: &str = "no-reply@sendsafely.com";

/// A trusted-device OpenPGP key pair.
///
/// The private key is unprotected (no passphrase) and must be stored in a
/// secret store (OS keychain, vault). It is zeroized on drop and redacted
/// from `Debug`.
#[derive(Clone)]
pub struct DeviceKeyPair {
    public_armored: String,
    private_armored: Zeroizing<String>,
}

impl DeviceKeyPair {
    /// Generate a new RSA-2048 key pair: a sign/certify primary key and an
    /// encryption subkey, with AES-256/SHA-256/uncompressed preferences.
    ///
    /// RSA generation takes a moment; run it off the UI thread.
    ///
    /// # Errors
    ///
    /// * [`CryptoError::Key`] if key generation or armoring fails
    pub fn generate() -> Result<Self, CryptoError> {
        let mut rng = rand::thread_rng();
        let mut subkey = SubkeyParamsBuilder::default();
        subkey
            .key_type(KeyType::Rsa(2048))
            .can_sign(false)
            .can_encrypt(EncryptionCaps::All)
            .can_authenticate(false);
        let mut params = SecretKeyParamsBuilder::default();
        params
            .key_type(KeyType::Rsa(2048))
            .can_certify(true)
            .can_sign(true)
            .can_encrypt(EncryptionCaps::None)
            .primary_user_id(DEVICE_USER_ID.into())
            .preferred_symmetric_algorithms(smallvec![SymmetricKeyAlgorithm::AES256])
            .preferred_hash_algorithms(smallvec![HashAlgorithm::Sha256])
            .preferred_compression_algorithms(smallvec![CompressionAlgorithm::Uncompressed])
            .subkeys(vec![subkey.build().map_err(CryptoError::key)?]);
        let secret = params
            .build()
            .map_err(CryptoError::key)?
            .generate(&mut rng)
            .map_err(CryptoError::key)?;
        let public = SignedPublicKey::from(secret.clone());
        Ok(Self {
            public_armored: public
                .to_armored_string(ArmorOptions::default())
                .map_err(CryptoError::key)?,
            private_armored: Zeroizing::new(
                secret
                    .to_armored_string(ArmorOptions::default())
                    .map_err(CryptoError::key)?,
            ),
        })
    }

    /// Load a key pair from a stored armored private key.
    ///
    /// # Errors
    ///
    /// * [`CryptoError::Key`] if the key cannot be parsed or armored
    pub fn from_private_armored(private_armored: &str) -> Result<Self, CryptoError> {
        let secret = parse_secret(private_armored)?;
        let public = SignedPublicKey::from(secret);
        Ok(Self {
            public_armored: public
                .to_armored_string(ArmorOptions::default())
                .map_err(CryptoError::key)?,
            private_armored: Zeroizing::new(private_armored.trim().to_owned()),
        })
    }

    /// The ASCII-armored public key (safe to share; uploaded to SendSafely).
    #[must_use]
    pub fn public_armored(&self) -> &str {
        &self.public_armored
    }

    /// The ASCII-armored private key. Store it in a secret store only.
    #[must_use]
    pub fn expose_private_armored(&self) -> &str {
        &self.private_armored
    }

    /// The primary key fingerprint (hex), for display.
    ///
    /// # Errors
    ///
    /// * [`CryptoError::Key`] if the stored key cannot be parsed
    pub fn fingerprint(&self) -> Result<String, CryptoError> {
        let secret = parse_secret(&self.private_armored)?;
        Ok(hex::encode(secret.fingerprint().as_bytes()))
    }

    /// Decrypt a keycode that was encrypted to this device.
    ///
    /// # Errors
    ///
    /// * See [`decrypt_keycode`]
    pub fn decrypt_keycode(&self, armored_message: &str) -> Result<Keycode, CryptoError> {
        decrypt_keycode(&self.private_armored, armored_message)
    }
}

impl fmt::Debug for DeviceKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceKeyPair")
            .field(
                "public_armored",
                &format!("{} bytes", self.public_armored.len()),
            )
            .field("private_armored", &"<redacted>")
            .finish()
    }
}

fn parse_secret(armored: &str) -> Result<SignedSecretKey, CryptoError> {
    let (key, _) = SignedSecretKey::from_string(armored.trim()).map_err(CryptoError::key)?;
    Ok(key)
}

/// Encrypt a keycode to a recipient's armored public key, returning an
/// ASCII-armored OpenPGP message (the body of `PUT /package/{id}/link/{keyId}/`).
///
/// The first subkey capable of encryption is used, falling back to the
/// primary key.
///
/// # Errors
///
/// * [`CryptoError::Key`] if the public key cannot be parsed or has no encryption key
/// * [`CryptoError::Encrypt`] if encryption fails
pub fn encrypt_keycode_for(public_armored: &str, keycode: &Keycode) -> Result<String, CryptoError> {
    let (public, _) =
        SignedPublicKey::from_string(public_armored.trim()).map_err(CryptoError::key)?;
    let mut rng = rand::thread_rng();
    let mut builder = MessageBuilder::from_bytes(
        MESSAGE_LITERAL_NAME.to_owned(),
        keycode.expose().as_bytes().to_vec(),
    )
    .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);

    if let Some(subkey) = public
        .public_subkeys
        .iter()
        .find(|k| k.algorithm().can_encrypt())
    {
        builder
            .encrypt_to_key(&mut rng, subkey)
            .map_err(CryptoError::encrypt)?;
    } else if public.primary_key.algorithm().can_encrypt() {
        builder
            .encrypt_to_key(&mut rng, &public.primary_key)
            .map_err(CryptoError::encrypt)?;
    } else {
        return Err(CryptoError::Key(
            "public key has no encryption-capable key".into(),
        ));
    }

    builder
        .to_armored_string(&mut rng, ArmorOptions::default())
        .map_err(CryptoError::encrypt)
}

/// Decrypt a keycode encrypted to a device's private key.
///
/// # Errors
///
/// * [`CryptoError::Key`] if the private key cannot be parsed
/// * [`CryptoError::Decrypt`] if the message is not for this key or is corrupt
/// * [`CryptoError::InvalidKeycode`] if the plaintext is not a keycode
pub fn decrypt_keycode(
    private_armored: &str,
    armored_message: &str,
) -> Result<Keycode, CryptoError> {
    let secret = parse_secret(private_armored)?;
    let (message, _) =
        Message::from_string(armored_message.trim()).map_err(CryptoError::decrypt)?;
    let mut decrypted = message
        .decrypt(&Password::empty(), &secret)
        .map_err(CryptoError::decrypt)?;
    if decrypted.is_compressed() {
        decrypted = decrypted.decompress().map_err(CryptoError::decrypt)?;
    }
    let plaintext = Zeroizing::new(decrypted.as_data_vec().map_err(CryptoError::decrypt)?);
    let text = std::str::from_utf8(&plaintext).map_err(|_| CryptoError::NotUtf8)?;
    Keycode::parse(text)
}

/// `smallvec!` without a direct `smallvec` dependency: rpgp's builder takes
/// `SmallVec`, which converts from a `Vec`.
mod smallvec_shim {
    macro_rules! smallvec {
        ($($x:expr),* $(,)?) => { vec![$($x),*].into() };
    }
    pub(crate) use smallvec;
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use super::*;

    static PAIR: LazyLock<DeviceKeyPair> = LazyLock::new(|| DeviceKeyPair::generate().unwrap());

    #[test]
    fn keycode_round_trip_through_device_key() {
        let keycode = Keycode::generate();
        let armored = encrypt_keycode_for(PAIR.public_armored(), &keycode).unwrap();
        assert!(armored.starts_with("-----BEGIN PGP MESSAGE-----"));
        assert_eq!(PAIR.decrypt_keycode(&armored).unwrap(), keycode);
    }

    #[test]
    fn reload_from_private_key() {
        let reloaded = DeviceKeyPair::from_private_armored(PAIR.expose_private_armored()).unwrap();
        assert_eq!(reloaded.fingerprint().unwrap(), PAIR.fingerprint().unwrap());
        assert!(
            reloaded
                .public_armored()
                .starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----")
        );
        assert!(!format!("{reloaded:?}").contains("PRIVATE"));
    }

    #[test]
    fn other_key_cannot_decrypt() {
        let other = DeviceKeyPair::generate().unwrap();
        let armored = encrypt_keycode_for(PAIR.public_armored(), &Keycode::generate()).unwrap();
        assert!(other.decrypt_keycode(&armored).is_err());
    }
}
