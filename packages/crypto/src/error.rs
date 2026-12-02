//! Crypto errors. Messages never contain key material.

/// An error from a cryptographic operation.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CryptoError {
    /// A keycode was malformed.
    #[error("invalid keycode: {0}")]
    InvalidKeycode(&'static str),
    /// A secure link could not be parsed.
    #[error("invalid secure link: {0}")]
    InvalidLink(&'static str),
    /// OpenPGP encryption failed.
    #[error("encryption failed: {0}")]
    Encrypt(String),
    /// OpenPGP decryption failed (wrong passphrase/key, corrupt or tampered data).
    #[error("decryption failed: {0}")]
    Decrypt(String),
    /// Decrypted data was not valid UTF-8 where text was expected.
    #[error("decrypted data is not valid UTF-8")]
    NotUtf8,
    /// Base64 decoding failed.
    #[error("invalid base64: {0}")]
    Base64(#[from] base64::DecodeError),
    /// Key generation or parsing failed.
    #[error("key error: {0}")]
    Key(String),
}

impl CryptoError {
    pub(crate) fn encrypt(e: impl std::fmt::Display) -> Self {
        Self::Encrypt(e.to_string())
    }

    pub(crate) fn decrypt(e: impl std::fmt::Display) -> Self {
        Self::Decrypt(e.to_string())
    }

    pub(crate) fn key(e: impl std::fmt::Display) -> Self {
        Self::Key(e.to_string())
    }
}
