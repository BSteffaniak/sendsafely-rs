//! Recipient endpoints.

use sendsafely_models::{ApiResponse, CountryCode, PackageId, Recipient, RecipientId};
use serde::Deserialize;
use serde_json::json;

use super::endpoint;
use crate::{Method, RequestBody, seg};

/// `PUT /package/{id}/recipient/` — add one recipient.
#[derive(Debug, Clone)]
pub struct AddRecipient {
    /// The package.
    pub package_id: PackageId,
    /// The recipient email.
    pub email: String,
}

endpoint!(AddRecipient => Recipient, Method::Put,
    |s| format!("/package/{}/recipient/", seg(s.package_id.as_str())),
    body: |s| RequestBody::json(&json!({ "email": s.email })),
    decode: |_s, env| env.parse_as("recipient"));

/// Result of adding several recipients at once.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AddRecipientsOutcome {
    /// Whether any recipient requires approval.
    pub approval_required: bool,
    /// Per-recipient results.
    pub recipients: Vec<RecipientOutcome>,
    /// Approvers, when required.
    pub approvers: Option<Vec<String>>,
}

/// One recipient's result within [`AddRecipientsOutcome`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RecipientOutcome {
    /// The per-recipient status.
    #[serde(default = "success")]
    pub response: ApiResponse,
    /// The per-recipient message.
    #[serde(default)]
    pub message: Option<String>,
    /// The recipient, when added.
    #[serde(flatten)]
    pub recipient: Recipient,
}

const fn success() -> ApiResponse {
    ApiResponse::Success
}

/// `PUT /package/{id}/recipients/` — add several recipients.
#[derive(Debug, Clone)]
pub struct AddRecipients {
    /// The package.
    pub package_id: PackageId,
    /// Recipient emails.
    pub emails: Vec<String>,
}

endpoint!(AddRecipients => AddRecipientsOutcome, Method::Put,
    |s| format!("/package/{}/recipients/", seg(s.package_id.as_str())),
    body: |s| RequestBody::json(&json!({ "emails": s.emails })),
    decode: |_s, env| env.parse_as("recipients"));

/// `GET /package/{id}/recipient/{recipientId}/` — one recipient.
#[derive(Debug, Clone)]
pub struct GetRecipient {
    /// The package.
    pub package_id: PackageId,
    /// The recipient.
    pub recipient_id: RecipientId,
}

endpoint!(GetRecipient => Recipient, Method::Get,
|s| format!("/package/{}/recipient/{}/", seg(s.package_id.as_str()), seg(s.recipient_id.as_str())),
decode: |_s, env| {
    // Some responses nest the recipient under `recipient`.
    if env.body.get("recipient").is_some_and(serde_json::Value::is_object) {
        env.field("recipient", "recipient")
    } else {
        env.parse_as("recipient")
    }
});

/// `POST /package/{id}/recipient/{recipientId}/` with `{phoneNumber, countrycode}` —
/// set the SMS verification number.
#[derive(Debug, Clone)]
pub struct UpdateRecipientPhone {
    /// The package.
    pub package_id: PackageId,
    /// The recipient.
    pub recipient_id: RecipientId,
    /// The phone number.
    pub phone_number: String,
    /// The country code.
    pub country_code: CountryCode,
}

endpoint!(UpdateRecipientPhone => (), Method::Post,
    |s| format!("/package/{}/recipient/{}/", seg(s.package_id.as_str()), seg(s.recipient_id.as_str())),
    body: |s| RequestBody::json(&json!({
        "phoneNumber": s.phone_number,
        "countrycode": s.country_code.as_str(),
    })),
    decode: |_s, env| Ok(()));

/// `POST /package/{id}/recipient/{recipientId}/` with `{roleName}` — set a workspace role.
#[derive(Debug, Clone)]
pub struct UpdateRecipientRole {
    /// The workspace.
    pub package_id: PackageId,
    /// The recipient.
    pub recipient_id: RecipientId,
    /// Role name (e.g. `VIEWER`, `CONTRIBUTOR`, `MANAGER`, `OWNER`).
    pub role_name: String,
}

endpoint!(UpdateRecipientRole => (), Method::Post,
    |s| format!("/package/{}/recipient/{}/", seg(s.package_id.as_str()), seg(s.recipient_id.as_str())),
    body: |s| RequestBody::json(&json!({ "roleName": s.role_name })),
    decode: |_s, env| Ok(()));

/// `DELETE /package/{id}/recipient/{recipientId}/` — remove a recipient.
#[derive(Debug, Clone)]
pub struct RemoveRecipient {
    /// The package.
    pub package_id: PackageId,
    /// The recipient.
    pub recipient_id: RecipientId,
}

endpoint!(RemoveRecipient => (), Method::Delete,
    |s| format!("/package/{}/recipient/{}/", seg(s.package_id.as_str()), seg(s.recipient_id.as_str())),
    decode: |_s, env| Ok(()));

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Endpoint, HttpResponse};

    #[test]
    fn add_recipients_outcome() {
        let out = AddRecipients {
            package_id: PackageId::new("P"),
            emails: vec!["a@b".into(), "bad".into()],
        }
        .decode(&HttpResponse {
            status: 200,
            headers: vec![],
            body: br#"{"response":"SUCCESS","approvalRequired":false,"recipients":[
                {"response":"SUCCESS","recipientId":"r1","email":"a@b"},
                {"response":"INVALID_EMAIL","message":"bad email","email":"bad"}]}"#
                .to_vec(),
        })
        .unwrap();
        assert_eq!(out.recipients.len(), 2);
        assert_eq!(out.recipients[0].recipient.recipient_id.as_str(), "r1");
        assert_eq!(out.recipients[1].response, ApiResponse::InvalidEmail);
    }
}
