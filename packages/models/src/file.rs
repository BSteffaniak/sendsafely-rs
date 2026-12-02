//! Files within packages and workspaces.

use serde::{Deserialize, Serialize};

use crate::de::{lenient_bool, lenient_u64, null_as_empty, null_as_empty_string};
use crate::ids::{FileId, UserId};

/// A file attached to a package (as listed in package information).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FileInfo {
    /// The file identifier.
    pub file_id: FileId,
    /// Original file name.
    #[serde(deserialize_with = "null_as_empty_string")]
    pub file_name: String,
    /// Plaintext size in bytes.
    #[serde(deserialize_with = "lenient_u64")]
    pub file_size: u64,
    /// Email of the uploader.
    #[serde(deserialize_with = "null_as_empty_string")]
    pub created_by_email: String,
    /// Number of encrypted segments.
    #[serde(deserialize_with = "lenient_u64", alias = "fileParts")]
    pub parts: u64,
    /// Raw upload timestamp.
    #[serde(deserialize_with = "null_as_empty_string", alias = "uploaded")]
    pub file_uploaded: String,
    /// Human-readable upload timestamp.
    #[serde(deserialize_with = "null_as_empty_string", alias = "uploadedStr")]
    pub file_uploaded_str: String,
}

/// Detailed file information (workspace file endpoints).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FileDetails {
    /// The file identifier.
    pub file_id: FileId,
    /// File name.
    #[serde(deserialize_with = "null_as_empty_string")]
    pub file_name: String,
    /// Size in bytes (sent as a string by this endpoint).
    #[serde(deserialize_with = "lenient_u64")]
    pub file_size: u64,
    /// Uploader email.
    #[serde(deserialize_with = "null_as_empty_string")]
    pub created_by_email: String,
    /// Uploader identifier.
    pub created_by_id: UserId,
    /// Raw upload timestamp.
    #[serde(deserialize_with = "null_as_empty_string")]
    pub uploaded: String,
    /// Human-readable upload timestamp.
    #[serde(deserialize_with = "null_as_empty_string")]
    pub uploaded_str: String,
    /// Version number of this file.
    #[serde(deserialize_with = "lenient_u64")]
    pub file_version: u64,
    /// Number of encrypted segments.
    #[serde(deserialize_with = "lenient_u64")]
    pub file_parts: u64,
    /// Whether the upload has completed.
    #[serde(deserialize_with = "lenient_bool")]
    pub file_uploaded: bool,
    /// Previous versions.
    #[serde(deserialize_with = "null_as_empty")]
    pub old_versions: Vec<FileVersion>,
}

/// A previous version of a workspace file.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FileVersion {
    /// The version's file identifier.
    pub file_id: FileId,
    /// File name.
    #[serde(deserialize_with = "null_as_empty_string")]
    pub file_name: String,
    /// Size in bytes.
    #[serde(deserialize_with = "lenient_u64")]
    pub file_size: u64,
    /// Uploader email.
    #[serde(deserialize_with = "null_as_empty_string")]
    pub created_by_email: String,
    /// Raw upload timestamp.
    #[serde(deserialize_with = "null_as_empty_string")]
    pub uploaded: String,
    /// Version number.
    #[serde(deserialize_with = "lenient_u64")]
    pub file_version: u64,
    /// Number of encrypted segments.
    #[serde(deserialize_with = "lenient_u64")]
    pub file_parts: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_info_parses_both_shapes() {
        let f: FileInfo = serde_json::from_str(
            r#"{"fileId":"f1","fileName":"a.pdf","fileSize":1048576,"parts":1,"fileUploadedStr":"Jan 1"}"#,
        )
        .unwrap();
        assert_eq!(f.file_size, 1_048_576);
        let f: FileDetails =
            serde_json::from_str(r#"{"fileId":"f1","fileSize":"42","fileParts":"3"}"#).unwrap();
        assert_eq!(f.file_size, 42);
        assert_eq!(f.file_parts, 3);
    }
}
