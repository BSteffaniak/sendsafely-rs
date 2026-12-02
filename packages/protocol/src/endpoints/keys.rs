//! Trusted-device public key and encrypted keycode endpoints.

use sendsafely_models::{PackageId, PublicKeyId, PublicKeyInfo, RecipientId};
use serde_json::json;

use super::endpoint;
use crate::{Method, RequestBody, seg};

/// `PUT /public-key/` — register a trusted-device public key.
#[derive(Debug, Clone)]
pub struct AddPublicKey {
    /// ASCII-armored public key.
    pub public_key: String,
    /// Description (e.g. device name).
    pub description: String,
}

endpoint!(AddPublicKey => PublicKeyInfo, Method::Put, |_s| "/public-key/".to_owned(),
    body: |s| RequestBody::json(&json!({ "publicKey": s.public_key, "description": s.description })),
    decode: |_s, env| env.parse_as("public key"));

/// `DELETE /public-key/{id}/` — revoke a trusted-device key.
#[derive(Debug, Clone)]
pub struct RevokePublicKey {
    /// The key.
    pub public_key_id: PublicKeyId,
}

endpoint!(RevokePublicKey => (), Method::Delete,
    |s| format!("/public-key/{}/", seg(s.public_key_id.as_str())),
    decode: |_s, env| Ok(()));

/// `GET /package/{id}/public-keys/` — all trusted-device keys that should
/// receive the package keycode.
#[derive(Debug, Clone)]
pub struct GetPackagePublicKeys {
    /// The package.
    pub package_id: PackageId,
}

endpoint!(GetPackagePublicKeys => Vec<PublicKeyInfo>, Method::Get,
    |s| format!("/package/{}/public-keys/", seg(s.package_id.as_str())),
    decode: |_s, env| Ok(env.field::<Option<Vec<PublicKeyInfo>>>("publicKeys", "public keys")?.unwrap_or_default()));

/// `GET /package/{id}/{recipientId}/public-keys/` — one recipient's keys.
#[derive(Debug, Clone)]
pub struct GetRecipientPublicKeys {
    /// The package.
    pub package_id: PackageId,
    /// The recipient.
    pub recipient_id: RecipientId,
}

endpoint!(GetRecipientPublicKeys => Vec<PublicKeyInfo>, Method::Get,
    |s| format!("/package/{}/{}/public-keys/", seg(s.package_id.as_str()), seg(s.recipient_id.as_str())),
    decode: |_s, env| Ok(env.field::<Option<Vec<PublicKeyInfo>>>("publicKeys", "public keys")?.unwrap_or_default()));

/// `PUT /package/{id}/link/{publicKeyId}/` — upload a keycode encrypted to a key.
#[derive(Debug, Clone)]
pub struct UploadEncryptedKeycode {
    /// The package.
    pub package_id: PackageId,
    /// The key the keycode was encrypted to.
    pub public_key_id: PublicKeyId,
    /// ASCII-armored encrypted keycode.
    pub encrypted_keycode: String,
}

endpoint!(UploadEncryptedKeycode => (), Method::Put,
    |s| format!("/package/{}/link/{}/", seg(s.package_id.as_str()), seg(s.public_key_id.as_str())),
    body: |s| RequestBody::json(&json!({ "keycode": s.encrypted_keycode })),
    decode: |_s, env| Ok(()));

/// `GET /package/{id}/link/{publicKeyId}/` — fetch the keycode encrypted to your key.
#[derive(Debug, Clone)]
pub struct GetEncryptedKeycode {
    /// The package.
    pub package_id: PackageId,
    /// Your trusted-device key.
    pub public_key_id: PublicKeyId,
}

endpoint!(GetEncryptedKeycode => String, Method::Get,
    |s| format!("/package/{}/link/{}/", seg(s.package_id.as_str()), seg(s.public_key_id.as_str())),
    decode: |_s, env| Ok(env.message));
