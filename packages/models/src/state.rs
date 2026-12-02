//! Package lifecycle state.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The lifecycle state of a package.
///
/// The server sends either the symbolic name (`PACKAGE_STATE_ACTIVE_COMPLETE`)
/// or the numeric code (`3`); both are accepted.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub enum PackageState {
    /// Deleted; some files had been fully uploaded (`-4`).
    DeletedPartiallyComplete,
    /// Deleted before completion (`-3`).
    DeletedIncomplete,
    /// A temporary, not-yet-used package (`-2`).
    Temp,
    /// Deleted after completion (`-1`).
    DeletedComplete,
    /// Being assembled; not yet finalized (`0`).
    #[default]
    InProgress,
    /// Expired before completion (`1`).
    ExpiredIncomplete,
    /// Expired after completion (`2`).
    ExpiredComplete,
    /// Finalized and available (`3`).
    ActiveComplete,
    /// Active but incomplete (`4`).
    ActiveIncomplete,
    /// Active, partially complete (`5`).
    ActivePartiallyComplete,
    /// Expired, partially complete (`6`).
    ExpiredPartiallyComplete,
    /// A state this SDK does not know about.
    Unknown(String),
}

impl PackageState {
    const TABLE: [(Self, &'static str, i64); 11] = [
        (
            Self::DeletedPartiallyComplete,
            "PACKAGE_STATE_DELETED_PARTIALLY_COMPLETE",
            -4,
        ),
        (
            Self::DeletedIncomplete,
            "PACKAGE_STATE_DELETED_INCOMPLETE",
            -3,
        ),
        (Self::Temp, "PACKAGE_STATE_TEMP", -2),
        (Self::DeletedComplete, "PACKAGE_STATE_DELETED_COMPLETE", -1),
        (Self::InProgress, "PACKAGE_STATE_IN_PROGRESS", 0),
        (
            Self::ExpiredIncomplete,
            "PACKAGE_STATE_EXPIRED_INCOMPLETE",
            1,
        ),
        (Self::ExpiredComplete, "PACKAGE_STATE_EXPIRED_COMPLETE", 2),
        (Self::ActiveComplete, "PACKAGE_STATE_ACTIVE_COMPLETE", 3),
        (Self::ActiveIncomplete, "PACKAGE_STATE_ACTIVE_INCOMPLETE", 4),
        (
            Self::ActivePartiallyComplete,
            "PACKAGE_STATE_ACTIVE_PARTIALLY_COMPLETE",
            5,
        ),
        (
            Self::ExpiredPartiallyComplete,
            "PACKAGE_STATE_EXPIRED_PARTIALLY_COMPLETE",
            6,
        ),
    ];

    /// Parse from the symbolic name.
    #[must_use]
    pub fn from_name(name: &str) -> Self {
        let upper = name.trim().to_ascii_uppercase();
        Self::TABLE
            .iter()
            .find(|(_, n, _)| *n == upper)
            .map_or_else(|| Self::Unknown(name.to_owned()), |(s, _, _)| s.clone())
    }

    /// Parse from the numeric code.
    #[must_use]
    pub fn from_code(code: i64) -> Self {
        Self::TABLE
            .iter()
            .find(|(_, _, c)| *c == code)
            .map_or_else(|| Self::Unknown(code.to_string()), |(s, _, _)| s.clone())
    }

    /// The symbolic wire name.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Unknown(s) => s,
            known => Self::TABLE
                .iter()
                .find(|(s, _, _)| s == known)
                .map_or("UNKNOWN", |(_, n, _)| n),
        }
    }

    /// The numeric code, if known.
    #[must_use]
    pub fn code(&self) -> Option<i64> {
        Self::TABLE
            .iter()
            .find(|(s, _, _)| s == self)
            .map(|(_, _, c)| *c)
    }

    /// Whether the package is active (sent and downloadable).
    #[must_use]
    pub const fn is_active(&self) -> bool {
        matches!(
            self,
            Self::ActiveComplete | Self::ActiveIncomplete | Self::ActivePartiallyComplete
        )
    }

    /// Whether the package has expired.
    #[must_use]
    pub const fn is_expired(&self) -> bool {
        matches!(
            self,
            Self::ExpiredComplete | Self::ExpiredIncomplete | Self::ExpiredPartiallyComplete
        )
    }

    /// Whether the package was deleted.
    #[must_use]
    pub const fn is_deleted(&self) -> bool {
        matches!(
            self,
            Self::DeletedComplete | Self::DeletedIncomplete | Self::DeletedPartiallyComplete
        )
    }

    /// Whether the package is a temporary placeholder.
    #[must_use]
    pub const fn is_temp(&self) -> bool {
        matches!(self, Self::Temp)
    }

    /// Whether a secure link may be generated for this package.
    #[must_use]
    pub const fn is_linkable(&self) -> bool {
        !self.is_temp() && !self.is_deleted()
    }

    /// A short human-readable label (e.g. `Active`, `Expired`).
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::DeletedComplete | Self::DeletedIncomplete | Self::DeletedPartiallyComplete => {
                "Deleted"
            }
            Self::Temp => "Draft",
            Self::InProgress => "In progress",
            Self::ExpiredComplete | Self::ExpiredIncomplete | Self::ExpiredPartiallyComplete => {
                "Expired"
            }
            Self::ActiveComplete => "Active",
            Self::ActiveIncomplete | Self::ActivePartiallyComplete => "Active (partial)",
            Self::Unknown(_) => "Unknown",
        }
    }
}

impl fmt::Display for PackageState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

impl Serialize for PackageState {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.name())
    }
}

impl<'de> Deserialize<'de> for PackageState {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Code(i64),
            Name(String),
        }
        Ok(match Option::<Raw>::deserialize(d)? {
            None => Self::default(),
            Some(Raw::Code(c)) => Self::from_code(c),
            Some(Raw::Name(n)) => n
                .trim()
                .parse::<i64>()
                .map_or_else(|_| Self::from_name(&n), Self::from_code),
        })
    }
}

/// Status filter for organization package searches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PackageStatusFilter {
    /// Active packages.
    Active,
    /// Expired packages.
    Expired,
    /// Archived (deleted) packages.
    Archived,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_and_code_round_trip() {
        for (state, name, code) in PackageState::TABLE {
            assert_eq!(PackageState::from_name(name), state);
            assert_eq!(PackageState::from_code(code), state);
            assert_eq!(state.name(), name);
            assert_eq!(state.code(), Some(code));
        }
    }

    #[test]
    fn deserializes_either_form() {
        let s: PackageState = serde_json::from_str("3").unwrap();
        assert!(s.is_active());
        let s: PackageState = serde_json::from_str("\"PACKAGE_STATE_EXPIRED_COMPLETE\"").unwrap();
        assert!(s.is_expired());
        let s: PackageState = serde_json::from_str("\"-2\"").unwrap();
        assert!(s.is_temp());
        assert!(!s.is_linkable());
        let s: PackageState = serde_json::from_str("\"BRAND_NEW\"").unwrap();
        assert_eq!(s, PackageState::Unknown("BRAND_NEW".into()));
    }
}
