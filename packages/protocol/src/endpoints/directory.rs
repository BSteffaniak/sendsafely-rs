//! Workspace directory endpoints.

use sendsafely_models::{Directory, DirectoryId, DirectorySummary, PackageId};
use serde_json::json;

use super::endpoint;
use crate::{Method, RequestBody, seg};

/// `PUT /package/{id}/directory/{parentId}/subdirectory/` — create a subdirectory.
#[derive(Debug, Clone)]
pub struct CreateDirectory {
    /// The workspace.
    pub package_id: PackageId,
    /// Parent directory.
    pub parent_directory_id: DirectoryId,
    /// New directory name.
    pub name: String,
}

endpoint!(CreateDirectory => DirectorySummary, Method::Put,
    |s| format!(
        "/package/{}/directory/{}/subdirectory/",
        seg(s.package_id.as_str()), seg(s.parent_directory_id.as_str())
    ),
    body: |s| RequestBody::json(&json!({ "directoryName": s.name })),
    decode: |_s, env| env.parse_as("created directory"));

/// `GET /package/{id}/directory/{dirId}` — directory contents.
#[derive(Debug, Clone)]
pub struct GetDirectory {
    /// The workspace.
    pub package_id: PackageId,
    /// The directory.
    pub directory_id: DirectoryId,
}

endpoint!(GetDirectory => Directory, Method::Get,
    |s| format!("/package/{}/directory/{}", seg(s.package_id.as_str()), seg(s.directory_id.as_str())),
    decode: |_s, env| env.parse_as("directory"));

/// `POST /package/{id}/directory/{dirId}` with `{directoryName}` — rename.
/// (Declared as GET-with-body in the Java SDK, which sends it as POST.)
#[derive(Debug, Clone)]
pub struct RenameDirectory {
    /// The workspace.
    pub package_id: PackageId,
    /// The directory.
    pub directory_id: DirectoryId,
    /// New name.
    pub name: String,
}

endpoint!(RenameDirectory => (), Method::Post,
    |s| format!("/package/{}/directory/{}", seg(s.package_id.as_str()), seg(s.directory_id.as_str())),
    body: |s| RequestBody::json(&json!({ "directoryName": s.name })),
    decode: |_s, env| Ok(()));

/// `DELETE /package/{id}/directory/{dirId}/` — delete a directory.
#[derive(Debug, Clone)]
pub struct DeleteDirectory {
    /// The workspace.
    pub package_id: PackageId,
    /// The directory.
    pub directory_id: DirectoryId,
}

endpoint!(DeleteDirectory => (), Method::Delete,
    |s| format!("/package/{}/directory/{}/", seg(s.package_id.as_str()), seg(s.directory_id.as_str())),
    decode: |_s, env| Ok(()));

/// `POST /package/{id}/move/{sourceId}/{targetId}/` — move a directory.
#[derive(Debug, Clone)]
pub struct MoveDirectory {
    /// The workspace.
    pub package_id: PackageId,
    /// Directory to move.
    pub source_directory_id: DirectoryId,
    /// New parent.
    pub target_directory_id: DirectoryId,
}

endpoint!(MoveDirectory => (), Method::Post,
    |s| format!(
        "/package/{}/move/{}/{}/",
        seg(s.package_id.as_str()), seg(s.source_directory_id.as_str()), seg(s.target_directory_id.as_str())
    ),
    decode: |_s, env| Ok(()));
