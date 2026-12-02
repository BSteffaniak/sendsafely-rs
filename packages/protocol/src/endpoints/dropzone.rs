//! Dropzone endpoints.
//!
//! Managing Dropzone recipients uses the signed API. Anonymous Dropzone
//! uploads use the `/drop-zone/v2.0` base with the Dropzone ID as the API key
//! (no signature) and otherwise mirror the package/file endpoints; build
//! those by wrapping a package endpoint in [`DropzoneRequest`].

use serde_json::json;

use super::endpoint;
use crate::{ApiBase, Endpoint, Envelope, HttpResponse, Method, ProtocolError, RequestBody};

/// `GET /user/dropzone-recipients/` — the user's Dropzone recipients.
#[derive(Debug, Clone, Default)]
pub struct ListDropzoneRecipients;

endpoint!(ListDropzoneRecipients => Vec<String>, Method::Get, |_s| "/user/dropzone-recipients/".to_owned(),
    decode: |_s, env| Ok(env
        .field::<Option<Vec<String>>>("recipientEmailAddresses", "dropzone recipients")?
        .unwrap_or_default()));

/// `PUT /user/dropzone-recipients/` — add a Dropzone recipient.
#[derive(Debug, Clone)]
pub struct AddDropzoneRecipient {
    /// Recipient email.
    pub email: String,
}

endpoint!(AddDropzoneRecipient => (), Method::Put, |_s| "/user/dropzone-recipients/".to_owned(),
    body: |s| RequestBody::json(&json!({ "userEmail": s.email })),
    decode: |_s, env| Ok(()));

/// `DELETE /user/dropzone-recipients/` — remove a Dropzone recipient.
#[derive(Debug, Clone)]
pub struct RemoveDropzoneRecipient {
    /// Recipient email.
    pub email: String,
}

endpoint!(RemoveDropzoneRecipient => (), Method::Delete, |_s| "/user/dropzone-recipients/".to_owned(),
    body: |s| RequestBody::json(&json!({ "userEmail": s.email })),
    decode: |_s, env| Ok(()));

/// Re-target any endpoint at the anonymous Dropzone API (`/drop-zone/v2.0`).
#[derive(Debug, Clone)]
pub struct DropzoneRequest<E>(pub E);

impl<E: Endpoint> Endpoint for DropzoneRequest<E> {
    type Output = E::Output;

    fn method(&self) -> Method {
        self.0.method()
    }

    fn path(&self) -> String {
        self.0.path()
    }

    fn base(&self) -> ApiBase {
        ApiBase::DropZone
    }

    fn query(&self) -> Vec<(&'static str, String)> {
        self.0.query()
    }

    fn body(&self) -> RequestBody {
        self.0.body()
    }

    fn decode_envelope(&self, envelope: Envelope) -> Result<Self::Output, ProtocolError> {
        self.0.decode_envelope(envelope)
    }

    fn decode(&self, response: &HttpResponse) -> Result<Self::Output, ProtocolError> {
        self.0.decode(response)
    }
}
