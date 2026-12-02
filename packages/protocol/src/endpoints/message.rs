//! Secure message endpoints.

use sendsafely_models::PackageId;
use serde_json::json;

use super::endpoint;
use crate::{Method, RequestBody, seg};

/// `PUT /package/{id}/message/` — attach an encrypted message (base64 OpenPGP).
#[derive(Debug, Clone)]
pub struct AddMessage {
    /// The package.
    pub package_id: PackageId,
    /// Base64 of the encrypted OpenPGP message.
    pub encrypted_message: String,
    /// `uploadType` identifier.
    pub upload_type: String,
}

endpoint!(AddMessage => (), Method::Put,
    |s| format!("/package/{}/message/", seg(s.package_id.as_str())),
    body: |s| RequestBody::json(&json!({ "uploadType": s.upload_type, "message": s.encrypted_message })),
    decode: |_s, env| Ok(()));

/// `GET /package/{id}/message/{checksum}/` — fetch the encrypted message.
#[derive(Debug, Clone)]
pub struct GetMessage {
    /// The package.
    pub package_id: PackageId,
    /// Keycode checksum.
    pub checksum: String,
}

endpoint!(GetMessage => String, Method::Get,
    |s| format!("/package/{}/message/{}/", seg(s.package_id.as_str()), seg(&s.checksum)),
    decode: |_s, env| Ok(env.message));
