//! The client-held keycode and the derived encryption passphrase.

use std::fmt;
use std::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::{CryptoRng, RngCore};
use sendsafely_models::ServerSecret;
use zeroize::Zeroizing;

use crate::CryptoError;

/// Number of random bytes in a keycode.
const KEYCODE_BYTES: usize = 32;

/// The client secret of a package.
///
/// 32 random bytes encoded as unpadded URL-safe base64 (43 characters of
/// `[A-Za-z0-9_-]`). It is never sent to the server in plaintext; it travels
/// only in the secure link's fragment or encrypted to trusted-device keys.
///
/// Zeroized on drop and redacted from `Debug`/`Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct Keycode(Zeroizing<String>);

impl Keycode {
    /// Generate a fresh keycode from the OS random number generator.
    #[must_use]
    pub fn generate() -> Self {
        Self::generate_with_rng(&mut rand::rngs::OsRng)
    }

    /// Generate a keycode from a caller-supplied RNG (deterministic tests).
    #[must_use]
    pub fn generate_with_rng<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut bytes = Zeroizing::new([0u8; KEYCODE_BYTES]);
        rng.fill_bytes(bytes.as_mut());
        Self(Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes.as_ref())))
    }

    /// Parse a keycode received from a link or a trusted-device decryption.
    ///
    /// Accepts any non-empty URL-safe base64 alphabet string (older clients
    /// produced keycodes of other lengths), trimming whitespace and a
    /// trailing `.`/`=` padding.
    ///
    /// # Errors
    ///
    /// * [`CryptoError::InvalidKeycode`] if empty or containing characters
    ///   outside `[A-Za-z0-9_-]`
    pub fn parse(value: &str) -> Result<Self, CryptoError> {
        let trimmed = value.trim().trim_end_matches(['=', '.']);
        if trimmed.is_empty() {
            return Err(CryptoError::InvalidKeycode("empty"));
        }
        if !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(CryptoError::InvalidKeycode(
                "contains characters outside the URL-safe base64 alphabet",
            ));
        }
        Ok(Self(Zeroizing::new(trimmed.to_owned())))
    }

    /// Expose the raw keycode. Handle with care: never log it.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl FromStr for Keycode {
    type Err = CryptoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Debug for Keycode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Keycode(<redacted>)")
    }
}

/// The OpenPGP password for a package: `serverSecret + keycode`.
#[derive(Clone)]
pub struct Passphrase(Zeroizing<String>);

impl Passphrase {
    /// Expose the raw passphrase. Handle with care.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Passphrase(<redacted>)")
    }
}

/// Derive the encryption passphrase for a package.
#[must_use]
pub fn passphrase(server_secret: &ServerSecret, keycode: &Keycode) -> Passphrase {
    let mut value = Zeroizing::new(String::with_capacity(
        server_secret.expose().len() + keycode.expose().len(),
    ));
    value.push_str(server_secret.expose());
    value.push_str(keycode.expose());
    Passphrase(value)
}

#[cfg(test)]
mod tests {
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    use super::*;

    #[test]
    fn generated_keycode_shape() {
        let k = Keycode::generate();
        assert_eq!(k.expose().len(), 43);
        assert!(Keycode::parse(k.expose()).is_ok());
        assert_ne!(Keycode::generate(), k);
    }

    #[test]
    fn deterministic_with_seeded_rng() {
        let a = Keycode::generate_with_rng(&mut StdRng::seed_from_u64(7));
        let b = Keycode::generate_with_rng(&mut StdRng::seed_from_u64(7));
        assert_eq!(a, b);
    }

    #[test]
    fn parse_rejects_bad_input() {
        assert!(Keycode::parse("").is_err());
        assert!(Keycode::parse("abc+/").is_err());
        assert_eq!(Keycode::parse(" abc_- ").unwrap().expose(), "abc_-");
        assert_eq!(Keycode::parse("abc..").unwrap().expose(), "abc");
    }

    #[test]
    fn debug_is_redacted() {
        let k = Keycode::parse("supersecret").unwrap();
        assert!(!format!("{k:?}").contains("supersecret"));
        let p = passphrase(&ServerSecret::new("server"), &k);
        assert_eq!(p.expose(), "serversupersecret");
        assert!(!format!("{p:?}").contains("server"));
    }
}
