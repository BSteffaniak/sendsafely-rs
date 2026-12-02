//! Package lifecycle endpoints.

use sendsafely_models::{
    ActivityLogEntry, ApiResponse, Package, PackageCode, PackageId, PackageList,
    PackageStatusFilter, ServerSecret,
};
use serde::Deserialize;
use serde_json::json;

use super::endpoint;
use crate::{Endpoint, Envelope, HttpResponse, Method, ProtocolError, RequestBody, seg};

/// The identifiers returned when a package is created.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CreatedPackage {
    /// The new package identifier.
    pub package_id: PackageId,
    /// The new package code.
    pub package_code: PackageCode,
    /// The server half of the passphrase.
    pub server_secret: ServerSecret,
}

/// `PUT /package/` — create a package (or a workspace when `workspace` is true).
#[derive(Debug, Clone, Default)]
pub struct CreatePackage {
    /// Create a workspace (virtual data room) instead of a package.
    pub workspace: bool,
    /// Create on behalf of another user (organization admins).
    pub package_user_email: Option<String>,
}

endpoint!(CreatePackage => CreatedPackage, Method::Put, |_s| "/package/".to_owned(),
    body: |s| {
        let mut body = json!({ "vdr": s.workspace });
        if let Some(email) = &s.package_user_email {
            body["packageUserEmail"] = json!(email);
        }
        RequestBody::json(&body)
    },
    decode: |_s, env| env.parse_as("created package"));

/// `GET /package/{id-or-code}/` — full package information.
#[derive(Debug, Clone)]
pub struct GetPackageInformation {
    /// A package ID or package code.
    pub package: String,
}

endpoint!(GetPackageInformation => Package, Method::Get,
    |s| format!("/package/{}/", seg(&s.package)),
    decode: |_s, env| env.parse_as("package information"));

/// Which package list to fetch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PackageListKind {
    /// Active packages sent by the user (`/package/`).
    Sent,
    /// Packages received by the user (`/package/received/`).
    Received,
    /// Archived packages (`/package/archived/`).
    Archived,
}

/// `GET /package/`, `/package/received/`, `/package/archived/` — paged listing.
#[derive(Debug, Clone)]
pub struct ListPackages {
    /// Which list.
    pub kind: PackageListKind,
    /// Index of the first row.
    pub row_index: u64,
    /// Rows per page.
    pub page_size: u64,
}

endpoint!(ListPackages => PackageList, Method::Get,
    |s| match s.kind {
        PackageListKind::Sent => "/package/".to_owned(),
        PackageListKind::Received => "/package/received/".to_owned(),
        PackageListKind::Archived => "/package/archived/".to_owned(),
    },
    query: |s| vec![("rowIndex", s.row_index.to_string()), ("pageSize", s.page_size.to_string())],
    decode: |_s, env| env.parse_as("package list"));

/// `POST /package/organization/` — search all packages in the organization (admins).
#[derive(Debug, Clone, Default)]
pub struct SearchOrganizationPackages {
    /// From date, `MM/dd/yyyy`.
    pub from_date: Option<String>,
    /// To date, `MM/dd/yyyy`.
    pub to_date: Option<String>,
    /// Sender email filter.
    pub sender: Option<String>,
    /// Status filter.
    pub status: Option<PackageStatusFilter>,
    /// Recipient email filter.
    pub recipient: Option<String>,
    /// File name filter.
    pub filename: Option<String>,
}

endpoint!(SearchOrganizationPackages => PackageList, Method::Post,
    |_s| "/package/organization/".to_owned(),
    body: |s| {
        let mut body = serde_json::Map::new();
        let mut put = |k: &str, v: Option<&String>| {
            if let Some(v) = v { body.insert(k.to_owned(), json!(v)); }
        };
        put("fromDate", s.from_date.as_ref());
        put("toDate", s.to_date.as_ref());
        put("sender", s.sender.as_ref());
        put("recipient", s.recipient.as_ref());
        put("filename", s.filename.as_ref());
        if let Some(status) = s.status {
            body.insert("status".to_owned(), json!(status));
        }
        RequestBody::json(&serde_json::Value::Object(body))
    },
    decode: |_s, env| env.parse_as("organization packages"));

/// `DELETE /package/{id}/` — archive/delete a package.
#[derive(Debug, Clone)]
pub struct DeletePackage {
    /// The package.
    pub package_id: PackageId,
}

endpoint!(DeletePackage => (), Method::Delete,
    |s| format!("/package/{}/", seg(s.package_id.as_str())),
    decode: |_s, env| Ok(()));

/// `DELETE /package/{id}/temp/` — delete an unfinalized temporary package.
#[derive(Debug, Clone)]
pub struct DeleteTempPackage {
    /// The package.
    pub package_id: PackageId,
}

endpoint!(DeleteTempPackage => (), Method::Delete,
    |s| format!("/package/{}/temp/", seg(s.package_id.as_str())),
    decode: |_s, env| Ok(()));

/// `POST /package/{id}/` with `{life}` — set the package lifetime in days (0 = never expire).
#[derive(Debug, Clone)]
pub struct UpdatePackageLife {
    /// The package.
    pub package_id: PackageId,
    /// Lifetime in days.
    pub life: u32,
}

endpoint!(UpdatePackageLife => (), Method::Post,
    |s| format!("/package/{}/", seg(s.package_id.as_str())),
    body: |s| RequestBody::json(&json!({ "life": s.life })),
    decode: |_s, env| Ok(()));

/// `POST /package/{id}/` with `{label}` — rename a package/workspace.
#[derive(Debug, Clone)]
pub struct UpdatePackageLabel {
    /// The package.
    pub package_id: PackageId,
    /// The new label.
    pub label: String,
}

endpoint!(UpdatePackageLabel => (), Method::Post,
    |s| format!("/package/{}/", seg(s.package_id.as_str())),
    body: |s| RequestBody::json(&json!({ "label": s.label })),
    decode: |_s, env| Ok(()));

/// The outcome of finalizing a package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalizeOutcome {
    /// The secure link without the keycode fragment.
    pub base_link: String,
    /// Whether the package awaits approval before recipients are notified.
    pub needs_approval: bool,
    /// Approvers, when approval is needed.
    pub approvers: Vec<String>,
}

/// `POST /package/{id}/finalize/` — seal the package and obtain its link.
#[derive(Debug, Clone)]
pub struct FinalizePackage {
    /// The package.
    pub package_id: PackageId,
    /// Keycode checksum.
    pub checksum: String,
    /// Optional package password.
    pub password: Option<String>,
    /// Hide recipients from each other.
    pub undisclosed_recipients: bool,
    /// Allow recipients to reply to all.
    pub allow_reply_all: bool,
}

impl Endpoint for FinalizePackage {
    type Output = FinalizeOutcome;

    fn method(&self) -> Method {
        Method::Post
    }

    fn path(&self) -> String {
        format!("/package/{}/finalize/", seg(self.package_id.as_str()))
    }

    fn body(&self) -> RequestBody {
        let mut body = json!({ "checksum": self.checksum });
        if let Some(password) = &self.password {
            body["password"] = json!(password);
        }
        if self.undisclosed_recipients {
            body["undisclosedRecipients"] = json!(true);
        }
        if self.allow_reply_all {
            body["allowReplyAll"] = json!(true);
        }
        RequestBody::json(&body)
    }

    fn decode_envelope(&self, envelope: Envelope) -> Result<FinalizeOutcome, ProtocolError> {
        let approvers: Vec<String> = envelope
            .field::<Option<Vec<String>>>("approvers", "approvers")
            .ok()
            .flatten()
            .unwrap_or_default();
        Ok(FinalizeOutcome {
            needs_approval: envelope.response == ApiResponse::PackageNeedsApproval,
            base_link: envelope.message,
            approvers,
        })
    }

    fn decode(&self, response: &HttpResponse) -> Result<FinalizeOutcome, ProtocolError> {
        let envelope = Envelope::parse(response)?.ensure_success()?;
        self.decode_envelope(envelope)
    }
}

/// `POST /package/{id}/notify/` — have the server email recipients the link.
///
/// This sends the keycode to the server, so it is only used when the caller
/// explicitly asks SendSafely to deliver notifications.
#[derive(Debug, Clone)]
pub struct NotifyRecipients {
    /// The package.
    pub package_id: PackageId,
    /// The keycode (sent to the server!).
    pub keycode: String,
}

endpoint!(NotifyRecipients => (), Method::Post,
    |s| format!("/package/{}/notify/", seg(s.package_id.as_str())),
    body: |s| RequestBody::json(&json!({ "keycode": s.keycode })),
    decode: |_s, env| Ok(()));

/// A page of workspace activity.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ActivityLogPage {
    /// Entries in this page.
    pub activity_log_entries: Vec<ActivityLogEntry>,
    /// Total entries.
    #[serde(deserialize_with = "lenient_count")]
    pub data_count: u64,
}

fn lenient_count<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(match v {
        Some(serde_json::Value::Number(n)) => n.as_u64().unwrap_or_default(),
        Some(serde_json::Value::String(s)) => s.trim().parse().unwrap_or_default(),
        _ => 0,
    })
}

/// `POST /package/{id}/activityLog/` with `{rowIndex}` — workspace activity
/// (10 rows per page). The Java SDK declares this as GET-with-body, which its
/// HTTP stack sends as POST.
#[derive(Debug, Clone)]
pub struct GetActivityLog {
    /// The workspace.
    pub package_id: PackageId,
    /// Index of the first row.
    pub row_index: u64,
}

endpoint!(GetActivityLog => ActivityLogPage, Method::Post,
    |s| format!("/package/{}/activityLog/", seg(s.package_id.as_str())),
    body: |s| RequestBody::json(&json!({ "rowIndex": s.row_index })),
    decode: |_s, env| env.parse_as("activity log"));

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Credentials, RequestContext, build_request};

    fn resp(body: &str) -> HttpResponse {
        HttpResponse {
            status: 200,
            headers: vec![],
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn finalize_handles_needs_approval() {
        let ep = FinalizePackage {
            package_id: PackageId::new("P1"),
            checksum: "c".into(),
            password: None,
            undisclosed_recipients: true,
            allow_reply_all: false,
        };
        let out = ep
            .decode(&resp(
                r#"{"response":"PACKAGE_NEEDS_APPROVAL","message":"https://h/receive/?packageCode=x","approvers":["boss@x"]}"#,
            ))
            .unwrap();
        assert!(out.needs_approval);
        assert_eq!(out.approvers, vec!["boss@x"]);
        assert_eq!(
            ep.body().signed_part(),
            r#"{"checksum":"c","undisclosedRecipients":true}"#
        );
    }

    #[test]
    fn create_package_request() {
        let creds = Credentials::api_key("k", "s");
        let ctx = RequestContext {
            host: "https://h",
            credentials: &creds,
            timestamp: "t",
            client_version: None,
            request_api: None,
        };
        let req = build_request(&ctx, &CreatePackage::default());
        assert_eq!(req.url, "https://h/api/v2.0/package/");
        assert_eq!(req.body, br#"{"vdr":false}"#);
        let created = CreatePackage::default()
            .decode(&resp(
                r#"{"response":"SUCCESS","packageId":"P1","packageCode":"C1","serverSecret":"S"}"#,
            ))
            .unwrap();
        assert_eq!(created.package_id.as_str(), "P1");
        assert_eq!(created.server_secret.expose(), "S");
    }

    #[test]
    fn list_query_not_signed() {
        let ep = ListPackages {
            kind: PackageListKind::Received,
            row_index: 0,
            page_size: 100,
        };
        assert_eq!(ep.path(), "/package/received/");
        assert_eq!(ep.query().len(), 2);
    }
}
