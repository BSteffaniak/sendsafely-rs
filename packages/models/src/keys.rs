//! Trusted-device public keys.

use serde::{Deserialize, Serialize};

use crate::de::null_as_empty_string;
use crate::ids::PublicKeyId;

/// A trusted-device public key registered with SendSafely.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PublicKeyInfo {
    /// The key identifier.
    #[serde(alias = "publicKeyId")]
    pub id: PublicKeyId,
    /// ASCII-armored public key, when included.
    #[serde(deserialize_with = "null_as_empty_string", alias = "publicKey")]
    pub key: String,
    /// User-supplied description.
    #[serde(deserialize_with = "null_as_empty_string")]
    pub description: String,
    /// Human-readable registration date.
    #[serde(deserialize_with = "null_as_empty_string")]
    pub date_str: String,
}
