//! Workspace directories.

use serde::{Deserialize, Serialize};

use crate::de::{null_as_empty, null_as_empty_string};
use crate::file::FileInfo;
use crate::ids::DirectoryId;

/// A workspace directory with its immediate contents.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Directory {
    /// The directory identifier.
    pub directory_id: DirectoryId,
    /// Display name.
    #[serde(deserialize_with = "null_as_empty_string", alias = "name")]
    pub directory_name: String,
    /// Files in this directory.
    #[serde(deserialize_with = "null_as_empty")]
    pub files: Vec<FileInfo>,
    /// Immediate subdirectories.
    #[serde(deserialize_with = "null_as_empty")]
    pub sub_directories: Vec<DirectorySummary>,
}

/// A subdirectory entry.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DirectorySummary {
    /// The directory identifier.
    pub directory_id: DirectoryId,
    /// Display name.
    #[serde(deserialize_with = "null_as_empty_string", alias = "directoryName")]
    pub name: String,
    /// Raw creation timestamp.
    #[serde(
        deserialize_with = "null_as_empty_string",
        alias = "directoryCreatedDate"
    )]
    pub created: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_parses_aliases() {
        let d: Directory = serde_json::from_str(
            r#"{"directoryId":"d1","name":"root","files":[],
                "subDirectories":[{"directoryId":"d2","directoryName":"docs","directoryCreatedDate":"x"}]}"#,
        )
        .unwrap();
        assert_eq!(d.directory_name, "root");
        assert_eq!(d.sub_directories[0].name, "docs");
        assert_eq!(d.sub_directories[0].created, "x");
    }
}
