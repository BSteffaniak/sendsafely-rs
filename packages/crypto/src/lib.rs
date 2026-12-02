#![cfg_attr(feature = "fail-on-warnings", deny(warnings))]
#![warn(clippy::all, clippy::pedantic, clippy::nursery, clippy::cargo)]
#![allow(clippy::multiple_crate_versions)]
#![forbid(unsafe_code)]

//! Client-side cryptography for SendSafely.
//!
//! SendSafely is end-to-end encrypted: the server never sees plaintext or
//! the client-held *keycode*. Everything that touches key material lives in
//! this crate, which performs no I/O.
//!
//! * [`Keycode`]: the 256-bit client secret embedded in the secure link
//!   fragment (`#keyCode=…`).
//! * [`checksum`]: `PBKDF2-HMAC-SHA256(keycode, packageCode, 1024, 32)`,
//!   proving knowledge of the keycode to the server without revealing it.
//! * [`Passphrase`]: `serverSecret + keycode`, the OpenPGP password.
//! * [`encrypt_segment`] / [`decrypt_segment`]: each upload segment is an
//!   independent OpenPGP message (SKESK v4 + SEIPD v1 with MDC, AES-256,
//!   uncompressed binary literal data).
//! * [`encrypt_message`] / [`decrypt_message`]: secure messages.
//! * [`DeviceKeyPair`]: trusted-device RSA keys used to recover keycodes.
//! * [`SecureLink`]: build, parse, and extract secure links.
//! * [`sign_request`]: API request signatures (HMAC-SHA256).

mod checksum;
mod device;
mod error;
mod keycode;
mod link;
mod pgp_ops;
mod signature;

pub use checksum::checksum;
pub use device::{DeviceKeyPair, decrypt_keycode, encrypt_keycode_for};
pub use error::CryptoError;
pub use keycode::{Keycode, Passphrase, passphrase};
pub use link::SecureLink;
pub use pgp_ops::{
    MESSAGE_LITERAL_NAME, decrypt_message, decrypt_segment, encrypt_message, encrypt_segment,
    encrypt_segment_with_rng,
};
pub use signature::sign_request;
