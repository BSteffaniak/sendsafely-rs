//! Credentials, version, user, and organization endpoints.

use sendsafely_models::{EnterpriseInfo, RecipientHistoryEntry, UserInfo};

use super::endpoint;
use crate::{Method, seg};

/// `GET /config/verify-credentials/` — returns the authenticated email.
#[derive(Debug, Clone, Default)]
pub struct VerifyCredentials;

endpoint!(VerifyCredentials => String, Method::Get, |_s| "/config/verify-credentials/".to_owned(),
    decode: |_s, env| Ok(env.message));

/// `GET /config/version/{api}/{version}/` — checks whether a client version
/// is still supported. Returns the server's `version` verdict.
#[derive(Debug, Clone)]
pub struct VerifyVersion {
    /// API identifier (e.g. `JAVA_API`).
    pub api: String,
    /// Client version.
    pub version: String,
}

endpoint!(VerifyVersion => String, Method::Get,
    |s| format!("/config/version/{}/{}/", seg(&s.api), seg(&s.version)),
    decode: |_s, env| Ok(env.string_or_message("version")));

/// `GET /user/` — information about the authenticated user.
#[derive(Debug, Clone, Default)]
pub struct GetUserInformation;

endpoint!(GetUserInformation => UserInfo, Method::Get, |_s| "/user/".to_owned(),
    decode: |_s, env| env.parse_as("user information"));

/// `GET /enterprise/` — organization settings.
#[derive(Debug, Clone, Default)]
pub struct GetEnterpriseInfo;

endpoint!(GetEnterpriseInfo => EnterpriseInfo, Method::Get, |_s| "/enterprise/".to_owned(),
    decode: |_s, env| env.parse_as("enterprise information"));

/// `GET /recipient/history/{email}/` — packages previously sent to a recipient.
#[derive(Debug, Clone)]
pub struct GetRecipientHistory {
    /// The recipient email.
    pub email: String,
}

endpoint!(GetRecipientHistory => Vec<RecipientHistoryEntry>, Method::Get,
    |s| format!("/recipient/history/{}/", seg(&s.email)),
    decode: |_s, env| env.field("packages", "recipient history"));
