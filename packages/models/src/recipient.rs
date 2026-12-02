//! Package recipients.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::de::{lenient_bool, lenient_opt_u64, null_as_empty, null_as_empty_string};
use crate::ids::RecipientId;

/// A recipient of a package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Recipient {
    /// The recipient identifier.
    pub recipient_id: RecipientId,
    /// The recipient's email address.
    #[serde(deserialize_with = "null_as_empty_string")]
    pub email: String,
    /// Whether this recipient requires approval before receiving the package.
    #[serde(deserialize_with = "lenient_bool", alias = "approvalRequired")]
    pub needs_approval: bool,
    /// Whether the client should look up this recipient's trusted-device
    /// public keys and upload an encrypted keycode for them.
    #[serde(deserialize_with = "lenient_opt_bool_default_true")]
    pub check_for_public_keys: bool,
    /// SMS verification numbers on file.
    #[serde(rename = "phonenumbers", deserialize_with = "null_as_empty")]
    pub phone_numbers: Vec<PhoneNumber>,
    /// Approver emails, when approval is required.
    #[serde(deserialize_with = "null_as_empty")]
    pub approvers: Vec<String>,
    /// Download/view confirmations.
    #[serde(deserialize_with = "null_as_empty")]
    pub confirmations: Vec<Confirmation>,
    /// Whether SMS verification was automatically enabled.
    #[serde(deserialize_with = "lenient_bool")]
    pub auto_enabled_number: bool,
    /// Workspace role name, for workspace members.
    #[serde(deserialize_with = "null_as_empty_string")]
    pub role_name: String,
}

impl Default for Recipient {
    fn default() -> Self {
        Self {
            recipient_id: RecipientId::default(),
            email: String::new(),
            needs_approval: false,
            // Absent means "yes, check": only an explicit `false` opts out.
            check_for_public_keys: true,
            phone_numbers: Vec::new(),
            approvers: Vec::new(),
            confirmations: Vec::new(),
            auto_enabled_number: false,
            role_name: String::new(),
        }
    }
}

fn lenient_opt_bool_default_true<'de, D: serde::Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    Ok(match Option::<serde_json::Value>::deserialize(d)? {
        Some(serde_json::Value::Bool(b)) => b,
        Some(serde_json::Value::Number(n)) => n.as_f64().is_none_or(|n| n != 0.0),
        Some(serde_json::Value::String(s)) => {
            !matches!(s.trim().to_ascii_lowercase().as_str(), "false" | "0")
        }
        _ => true,
    })
}

/// A phone number registered for SMS verification.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PhoneNumber {
    /// The phone number (without country dialing code).
    #[serde(rename = "phonenumber", deserialize_with = "null_as_empty_string")]
    pub phone_number: String,
    /// The country dialing code (e.g. `1` for the US).
    #[serde(deserialize_with = "lenient_opt_u64")]
    pub country_code: Option<u64>,
    /// Whether this number was used for the most recent verification.
    #[serde(deserialize_with = "lenient_bool")]
    pub was_used_most_recently: bool,
}

/// A record of a recipient accessing a package.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Confirmation {
    /// Source IP address.
    #[serde(deserialize_with = "null_as_empty_string")]
    pub ip_address: String,
    /// Raw server timestamp.
    #[serde(deserialize_with = "null_as_empty_string")]
    pub timestamp: String,
    /// The file accessed, if file-specific.
    #[serde(deserialize_with = "null_as_empty_string")]
    pub file: String,
}

/// An SMS country code as accepted by the recipient-update endpoint.
///
/// The server expects ISO 3166-1 alpha-2 names (`US`, `GB`, …), or `OTHER`
/// when the phone number carries its own `+NN` dialing prefix.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CountryCode(String);

impl CountryCode {
    /// United States.
    pub const US: &'static str = "US";
    /// United Kingdom.
    pub const GB: &'static str = "GB";
    /// Use when the number includes an explicit `+NN` prefix.
    pub const OTHER: &'static str = "OTHER";

    /// Create from an ISO alpha-2 name (normalized to upper case).
    #[must_use]
    pub fn new(code: &str) -> Self {
        Self(code.trim().to_ascii_uppercase())
    }

    /// Choose a code for a phone number: `OTHER` if it carries a `+` prefix,
    /// otherwise the supplied default.
    #[must_use]
    pub fn for_number(number: &str, default: &str) -> Self {
        if number.trim_start().starts_with('+') {
            Self::new(Self::OTHER)
        } else {
            Self::new(default)
        }
    }

    /// The wire value.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for CountryCode {
    fn default() -> Self {
        Self::new(Self::US)
    }
}

impl fmt::Display for CountryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recipient_parses() {
        let r: Recipient = serde_json::from_str(
            r#"{"recipientId":"r1","email":"a@b.c","needsApproval":false,
                "phonenumbers":[{"phonenumber":"5551234","countryCode":1,"wasUsedMostRecently":true}],
                "approvers":null,"confirmations":[{"ipAddress":"1.2.3.4","timestamp":"x","file":"f"}]}"#,
        )
        .unwrap();
        assert_eq!(r.recipient_id.as_str(), "r1");
        assert!(r.check_for_public_keys, "defaults to true when absent");
        assert_eq!(r.phone_numbers[0].country_code, Some(1));
        assert_eq!(r.approvers, Vec::<String>::new());
        assert_eq!(r.confirmations.len(), 1);

        let r: Recipient =
            serde_json::from_str(r#"{"recipientId":"r2","checkForPublicKeys":false}"#).unwrap();
        assert!(!r.check_for_public_keys);
    }

    #[test]
    fn country_code_for_number() {
        assert_eq!(CountryCode::for_number("+44 20", "US").as_str(), "OTHER");
        assert_eq!(CountryCode::for_number("5551234", "us").as_str(), "US");
    }
}
