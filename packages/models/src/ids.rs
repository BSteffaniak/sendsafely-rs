//! Strongly typed identifiers.
//!
//! Every identifier is an opaque string on the wire. Newtypes prevent mixing
//! up, say, a package ID with a package code (both are accepted by some
//! endpoints, but they mean different things).

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};

macro_rules! string_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            /// Wrap a raw identifier.
            #[must_use]
            pub fn new(value: impl Into<String>) -> Self {
                Self(value.into())
            }

            /// The raw identifier.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// Consume into the raw identifier.
            #[must_use]
            pub fn into_inner(self) -> String {
                self.0
            }

            /// Whether the identifier is empty (absent on the wire).
            #[must_use]
            pub const fn is_empty(&self) -> bool {
                self.0.is_empty()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl From<String> for $name {
            fn from(value: String) -> Self {
                Self(value)
            }
        }

        impl From<&str> for $name {
            fn from(value: &str) -> Self {
                Self(value.to_owned())
            }
        }

        impl From<&String> for $name {
            fn from(value: &String) -> Self {
                Self(value.clone())
            }
        }

        // Some endpoints return numeric identifiers; accept both forms.
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                crate::de::null_as_empty_string(d).map(Self)
            }
        }
    };
}

string_id!(
    /// A package identifier (`packageId`), e.g. `ABCD-1234`.
    PackageId
);
string_id!(
    /// A package code (`packageCode`): the public, link-embedded identifier
    /// that also salts the keycode checksum.
    PackageCode
);
string_id!(
    /// A file identifier within a package.
    FileId
);
string_id!(
    /// A workspace directory identifier.
    DirectoryId
);
string_id!(
    /// A recipient identifier within a package.
    RecipientId
);
string_id!(
    /// A registered trusted-device public key identifier.
    PublicKeyId
);
string_id!(
    /// A contact group identifier.
    ContactGroupId
);
string_id!(
    /// A user identifier.
    UserId
);
string_id!(
    /// A Dropzone identifier (used as the API key for anonymous uploads).
    DropzoneId
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeric_ids_deserialize() {
        let id: FileId = serde_json::from_str("12345").unwrap();
        assert_eq!(id.as_str(), "12345");
        let id: PackageId = serde_json::from_str("\"ABCD-1234\"").unwrap();
        assert_eq!(id.to_string(), "ABCD-1234");
        let id: PackageId = serde_json::from_str("null").unwrap();
        assert!(id.is_empty());
    }
}
