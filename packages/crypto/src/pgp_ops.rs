//! OpenPGP symmetric encryption of file segments and secure messages.
//!
//! Output format (matching the official JavaScript and Python SDKs):
//!
//! * SKESK v4, iterated+salted S2K, SHA-256, count byte `0x60` (65536), AES-256
//! * SEIPD v1 with MDC (integrity protected; no AEAD)
//! * no compression; binary (`'b'`) literal data
//!
//! Decryption additionally accepts the Java SDK's SHA-1 S2K, optional marker
//! and compressed-data packets. Messages without integrity protection
//! (legacy SED) are rejected.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use pgp::composed::{Message, MessageBuilder};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::types::{Password, StringToKey};
use rand::{CryptoRng, Rng};
use zeroize::Zeroizing;

use crate::{CryptoError, Passphrase};

/// Literal-data file name used for secure messages and keycodes.
pub const MESSAGE_LITERAL_NAME: &str = "_CONSOLE";

/// S2K iteration count byte (decodes to 65536 bytes hashed).
const S2K_COUNT: u8 = 0x60;

/// Encrypt one plaintext segment into a standalone binary OpenPGP message.
///
/// # Errors
///
/// * [`CryptoError::Encrypt`] if OpenPGP serialization fails
pub fn encrypt_segment(
    plaintext: &[u8],
    passphrase: &Passphrase,
    file_name: &str,
) -> Result<Vec<u8>, CryptoError> {
    encrypt_segment_with_rng(rand::thread_rng(), plaintext, passphrase, file_name)
}

/// [`encrypt_segment`] with a caller-supplied RNG.
///
/// # Errors
///
/// * [`CryptoError::Encrypt`] if OpenPGP serialization fails
pub fn encrypt_segment_with_rng<R: Rng + CryptoRng>(
    mut rng: R,
    plaintext: &[u8],
    passphrase: &Passphrase,
    file_name: &str,
) -> Result<Vec<u8>, CryptoError> {
    let s2k = StringToKey::new_iterated(&mut rng, HashAlgorithm::Sha256, S2K_COUNT);
    let mut builder = MessageBuilder::from_bytes(file_name.to_owned(), plaintext.to_vec())
        .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);
    builder
        .encrypt_with_password(s2k, &Password::from(passphrase.expose()))
        .map_err(CryptoError::encrypt)?;
    builder.to_vec(&mut rng).map_err(CryptoError::encrypt)
}

/// Decrypt one binary OpenPGP segment.
///
/// # Errors
///
/// * [`CryptoError::Decrypt`] on a wrong passphrase, malformed or tampered data
pub fn decrypt_segment(ciphertext: &[u8], passphrase: &Passphrase) -> Result<Vec<u8>, CryptoError> {
    let message = Message::from_bytes(ciphertext).map_err(CryptoError::decrypt)?;
    let mut decrypted = message
        .decrypt_with_password(&Password::from(passphrase.expose()))
        .map_err(CryptoError::decrypt)?;
    if decrypted.is_compressed() {
        decrypted = decrypted.decompress().map_err(CryptoError::decrypt)?;
    }
    // Reading to the end verifies the MDC; a mismatch surfaces as an error.
    decrypted.as_data_vec().map_err(CryptoError::decrypt)
}

/// Encrypt a secure message, returning standard base64 of the binary
/// OpenPGP message (the wire format of `PUT /package/{id}/message/`).
///
/// # Errors
///
/// * [`CryptoError::Encrypt`] if OpenPGP serialization fails
pub fn encrypt_message(message: &str, passphrase: &Passphrase) -> Result<String, CryptoError> {
    let bytes = encrypt_segment(message.as_bytes(), passphrase, MESSAGE_LITERAL_NAME)?;
    Ok(STANDARD.encode(bytes))
}

/// Decrypt a secure message from its base64 wire form.
///
/// Armored input is accepted as well, for robustness.
///
/// # Errors
///
/// * [`CryptoError::Base64`] if the input is not base64
/// * [`CryptoError::Decrypt`] on a wrong passphrase or corrupt data
/// * [`CryptoError::NotUtf8`] if the plaintext is not UTF-8
pub fn decrypt_message(encoded: &str, passphrase: &Passphrase) -> Result<String, CryptoError> {
    let trimmed = encoded.trim();
    let plaintext = if trimmed.starts_with("-----BEGIN PGP MESSAGE-----") {
        let (message, _) = Message::from_string(trimmed).map_err(CryptoError::decrypt)?;
        let mut decrypted = message
            .decrypt_with_password(&Password::from(passphrase.expose()))
            .map_err(CryptoError::decrypt)?;
        if decrypted.is_compressed() {
            decrypted = decrypted.decompress().map_err(CryptoError::decrypt)?;
        }
        Zeroizing::new(decrypted.as_data_vec().map_err(CryptoError::decrypt)?)
    } else {
        let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
        let bytes = STANDARD.decode(compact)?;
        Zeroizing::new(decrypt_segment(&bytes, passphrase)?)
    };
    String::from_utf8(plaintext.to_vec()).map_err(|_| CryptoError::NotUtf8)
}

#[cfg(test)]
mod tests {
    use pgp::packet::{Packet, PacketParser};
    use sendsafely_models::ServerSecret;

    use super::*;
    use crate::{Keycode, passphrase};

    fn pass(secret: &str) -> Passphrase {
        passphrase(
            &ServerSecret::new(secret),
            &Keycode::parse("Mtj1r_U6JsLsvbhi6xpd6GJCEIjCSdjOfQvlbYTZX5k").unwrap(),
        )
    }

    #[test]
    fn segment_round_trip() {
        let p = pass("server-secret");
        for size in [0usize, 1, 1000, 2_621_440 + 17] {
            let data: Vec<u8> = (0..size).map(|i| u8::try_from(i % 251).unwrap()).collect();
            let enc = encrypt_segment(&data, &p, "report.pdf").unwrap();
            assert_ne!(enc, data);
            assert_eq!(decrypt_segment(&enc, &p).unwrap(), data);
        }
    }

    #[test]
    fn wrong_passphrase_fails() {
        let enc = encrypt_segment(b"hello", &pass("a"), "f").unwrap();
        assert!(decrypt_segment(&enc, &pass("b")).is_err());
    }

    #[test]
    fn tampering_is_detected() {
        let p = pass("a");
        let mut enc = encrypt_segment(&[7u8; 4096], &p, "f").unwrap();
        let mid = enc.len() / 2;
        enc[mid] ^= 0x01;
        assert!(decrypt_segment(&enc, &p).is_err());
    }

    #[test]
    fn packet_structure_matches_official_sdks() {
        let enc = encrypt_segment(b"payload", &pass("s"), "f.bin").unwrap();
        let packets: Vec<Packet> = PacketParser::new(&enc[..])
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(packets.len(), 2, "SKESK followed by SEIPD");
        match &packets[0] {
            Packet::SymKeyEncryptedSessionKey(skesk) => {
                assert_eq!(skesk.sym_algorithm(), Some(SymmetricKeyAlgorithm::AES256));
                match skesk.s2k() {
                    Some(StringToKey::IteratedAndSalted {
                        hash_alg, count, ..
                    }) => {
                        assert_eq!(*hash_alg, HashAlgorithm::Sha256);
                        assert_eq!(*count, S2K_COUNT);
                    }
                    other => panic!("unexpected s2k {other:?}"),
                }
            }
            other => panic!("expected SKESK, got {other:?}"),
        }
        assert!(matches!(packets[1], Packet::SymEncryptedProtectedData(_)));
    }

    #[test]
    fn message_round_trip() {
        let p = pass("srv");
        let msg = "Numbers attached — please review ✓";
        let enc = encrypt_message(msg, &p).unwrap();
        assert!(STANDARD.decode(&enc).is_ok());
        assert_eq!(decrypt_message(&enc, &p).unwrap(), msg);
    }

    #[test]
    fn decrypts_sha1_s2k_like_java_sdk() {
        // Produced by GnuPG with the Java SDK's parameters: SKESK v4 with no
        // encrypted session key, SHA-1 iterated S2K (count 96), AES-256,
        // SEIPD v1/MDC, uncompressed:
        // gpg --symmetric --cipher-algo AES256 --s2k-digest-algo SHA1 \
        //     --s2k-mode 3 --s2k-count 65536 --compress-algo none --force-mdc
        let enc = include_bytes!("../tests/fixtures/sha1_s2k.pgp");
        assert_eq!(
            decrypt_segment(enc, &pass("srv")).unwrap(),
            b"java sdk compat"
        );
    }

    #[test]
    fn decrypts_compressed_messages() {
        let p = pass("srv");
        let mut rng = rand::thread_rng();
        let s2k = StringToKey::new_iterated(&mut rng, HashAlgorithm::Sha256, S2K_COUNT);
        let mut builder = MessageBuilder::from_bytes("x".to_owned(), vec![b'z'; 10_000])
            .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);
        builder.compression(pgp::types::CompressionAlgorithm::ZIP);
        builder
            .encrypt_with_password(s2k, &Password::from(p.expose()))
            .unwrap();
        let enc = builder.to_vec(&mut rng).unwrap();
        assert_eq!(decrypt_segment(&enc, &p).unwrap(), vec![b'z'; 10_000]);
    }
}
