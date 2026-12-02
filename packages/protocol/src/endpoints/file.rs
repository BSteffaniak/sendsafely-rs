//! File upload, download, and management endpoints.

use sendsafely_models::{DirectoryId, FileDetails, FileId, PackageId};
use serde::Deserialize;
use serde_json::json;

use super::endpoint;
use crate::{Endpoint, Envelope, HttpResponse, Method, ProtocolError, RequestBody, seg};

/// `/package/{id}[/directory/{dir}]/file/{fileId}{suffix}`.
fn file_path(
    package_id: &PackageId,
    directory_id: Option<&DirectoryId>,
    file_id: &FileId,
    suffix: &str,
) -> String {
    let package = seg(package_id.as_str());
    let file = seg(file_id.as_str());
    directory_id.map_or_else(
        || format!("/package/{package}/file/{file}{suffix}"),
        |dir| {
            format!(
                "/package/{package}/directory/{}/file/{file}{suffix}",
                seg(dir.as_str())
            )
        },
    )
}

/// `PUT /package/{id}/file/` — register a file and obtain its ID.
#[derive(Debug, Clone)]
pub struct CreateFile {
    /// The package.
    pub package_id: PackageId,
    /// File name.
    pub file_name: String,
    /// Plaintext size in bytes.
    pub file_size: u64,
    /// Number of segments.
    pub parts: u64,
    /// Target workspace directory.
    pub directory_id: Option<DirectoryId>,
    /// `uploadType` identifier.
    pub upload_type: String,
}

endpoint!(CreateFile => FileId, Method::Put,
    |s| format!("/package/{}/file/", seg(s.package_id.as_str())),
    body: |s| {
        let mut body = json!({
            "uploadType": s.upload_type,
            "filename": s.file_name,
            "filesize": s.file_size,
            "parts": s.parts,
        });
        if let Some(dir) = &s.directory_id {
            body["directoryId"] = json!(dir.as_str());
        }
        RequestBody::json(&body)
    },
    decode: |_s, env| Ok(FileId::new(env.string_or_message("fileId"))));

/// A presigned URL for one segment.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PresignedUrl {
    /// 1-based segment number.
    pub part: u64,
    /// The URL (contains credentials in its query; do not log).
    pub url: String,
}

/// `POST /package/{id}/file/{fileId}/upload-urls/` — presigned S3 PUT URLs
/// starting at `part` (up to 25 per call).
#[derive(Debug, Clone)]
pub struct GetUploadUrls {
    /// The package.
    pub package_id: PackageId,
    /// The file.
    pub file_id: FileId,
    /// First segment wanted.
    pub part: u64,
    /// Request proxy URLs instead of S3.
    pub force_proxy: bool,
}

endpoint!(GetUploadUrls => Vec<PresignedUrl>, Method::Post,
    |s| format!("/package/{}/file/{}/upload-urls/", seg(s.package_id.as_str()), seg(s.file_id.as_str())),
    body: |s| RequestBody::json(&json!({ "part": s.part, "forceProxy": s.force_proxy })),
    decode: |_s, env| env.field("uploadUrls", "upload URLs"));

/// `POST /package/{id}/file/{fileId}/` — proxy upload of one encrypted
/// segment as multipart form data (the Java SDK path).
#[derive(Clone)]
pub struct UploadSegment {
    /// The package.
    pub package_id: PackageId,
    /// The file.
    pub file_id: FileId,
    /// 1-based segment number.
    pub part: u64,
    /// File name for the multipart part.
    pub file_name: String,
    /// Encrypted segment.
    pub data: Vec<u8>,
    /// Target workspace directory.
    pub directory_id: Option<DirectoryId>,
    /// `uploadType` identifier.
    pub upload_type: String,
}

impl std::fmt::Debug for UploadSegment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UploadSegment")
            .field("package_id", &self.package_id)
            .field("file_id", &self.file_id)
            .field("part", &self.part)
            .field("bytes", &self.data.len())
            .finish_non_exhaustive()
    }
}

impl Endpoint for UploadSegment {
    type Output = ();

    fn method(&self) -> Method {
        Method::Post
    }

    fn path(&self) -> String {
        format!(
            "/package/{}/file/{}/",
            seg(self.package_id.as_str()),
            seg(self.file_id.as_str())
        )
    }

    fn body(&self) -> RequestBody {
        // `filePart` is a string on the wire.
        let mut request_data = json!({
            "uploadType": self.upload_type,
            "filePart": self.part.to_string(),
        });
        if let Some(dir) = &self.directory_id {
            request_data["directoryId"] = json!(dir.as_str());
        }
        RequestBody::Multipart {
            request_data: request_data.to_string(),
            file_name: self.file_name.clone(),
            data: self.data.clone(),
        }
    }

    fn decode_envelope(&self, _envelope: Envelope) -> Result<(), ProtocolError> {
        Ok(())
    }
}

/// `POST /package/{id}/file/{fileId}/upload-complete/` — signal that every
/// segment was uploaded to S3. Returns whether the server accepted it.
#[derive(Debug, Clone)]
pub struct UploadComplete {
    /// The package.
    pub package_id: PackageId,
    /// The file.
    pub file_id: FileId,
    /// Target workspace directory.
    pub directory_id: Option<DirectoryId>,
}

endpoint!(UploadComplete => bool, Method::Post,
    |s| format!("/package/{}/file/{}/upload-complete/", seg(s.package_id.as_str()), seg(s.file_id.as_str())),
    body: |s| {
        let mut body = json!({ "complete": true });
        if let Some(dir) = &s.directory_id {
            body["directoryId"] = json!(dir.as_str());
        }
        RequestBody::json(&body)
    },
    decode: |_s, env| Ok(env.message.trim().eq_ignore_ascii_case("true") || env.message.is_empty()));

/// `POST .../file/{fileId}/download-urls/` — presigned download URLs for a
/// range of segments (up to 25 per call).
#[derive(Debug, Clone)]
pub struct GetDownloadUrls {
    /// The package.
    pub package_id: PackageId,
    /// Workspace directory, for workspace files.
    pub directory_id: Option<DirectoryId>,
    /// The file.
    pub file_id: FileId,
    /// First segment (1-based, inclusive).
    pub start_segment: u64,
    /// Last segment (inclusive).
    pub end_segment: u64,
    /// Keycode checksum.
    pub checksum: String,
    /// Request proxy URLs instead of S3.
    pub force_proxy: bool,
    /// Package password, when required.
    pub password: Option<String>,
}

endpoint!(GetDownloadUrls => Vec<PresignedUrl>, Method::Post,
    |s| file_path(&s.package_id, s.directory_id.as_ref(), &s.file_id, "/download-urls/"),
    body: |s| {
        let mut body = json!({
            "startSegment": s.start_segment,
            "endSegment": s.end_segment,
            "checksum": s.checksum,
            "forceProxy": s.force_proxy,
        });
        if let Some(password) = &s.password {
            body["password"] = json!(password);
        }
        RequestBody::json(&body)
    },
    decode: |_s, env| env.field("downloadUrls", "download URLs"));

/// `POST .../file/{fileId}/download/` — legacy/proxy download of one
/// encrypted segment. Returns raw bytes.
#[derive(Debug, Clone)]
pub struct DownloadSegment {
    /// The package.
    pub package_id: PackageId,
    /// Workspace directory, for workspace files.
    pub directory_id: Option<DirectoryId>,
    /// The file.
    pub file_id: FileId,
    /// 1-based segment number.
    pub part: u64,
    /// Keycode checksum.
    pub checksum: String,
    /// Package password, when required.
    pub password: Option<String>,
    /// `api` identifier.
    pub api: String,
}

impl Endpoint for DownloadSegment {
    type Output = Vec<u8>;

    fn method(&self) -> Method {
        Method::Post
    }

    fn path(&self) -> String {
        file_path(
            &self.package_id,
            self.directory_id.as_ref(),
            &self.file_id,
            "/download/",
        )
    }

    fn body(&self) -> RequestBody {
        let mut body = json!({ "checksum": self.checksum, "part": self.part, "api": self.api });
        if let Some(password) = &self.password {
            body["password"] = json!(password);
        }
        RequestBody::json(&body)
    }

    fn decode_envelope(&self, envelope: Envelope) -> Result<Vec<u8>, ProtocolError> {
        // A JSON envelope on this endpoint is always an error (e.g. PASSWORD_REQUIRED).
        Err(envelope.into_error())
    }

    fn decode(&self, response: &HttpResponse) -> Result<Vec<u8>, ProtocolError> {
        if response.is_success() && response.is_binary() {
            return Ok(response.body.clone());
        }
        let envelope = Envelope::parse(response)?;
        self.decode_envelope(envelope)
    }
}

/// `GET .../file/{fileId}` — detailed file information.
#[derive(Debug, Clone)]
pub struct GetFileInformation {
    /// The package.
    pub package_id: PackageId,
    /// Directory (use the package root for non-workspace packages).
    pub directory_id: Option<DirectoryId>,
    /// The file.
    pub file_id: FileId,
}

endpoint!(GetFileInformation => FileDetails, Method::Get,
|s| file_path(&s.package_id, s.directory_id.as_ref(), &s.file_id, ""),
decode: |_s, env| {
    if env.body.get("file").is_some_and(serde_json::Value::is_object) {
        env.field("file", "file information")
    } else {
        env.parse_as("file information")
    }
});

/// `GET /package/{id}/file/{fileId}/history/` — download history of a file.
#[derive(Debug, Clone)]
pub struct GetFileHistory {
    /// The package.
    pub package_id: PackageId,
    /// The file.
    pub file_id: FileId,
}

endpoint!(GetFileHistory => Vec<serde_json::Value>, Method::Get,
|s| format!("/package/{}/file/{}/history/", seg(s.package_id.as_str()), seg(s.file_id.as_str())),
decode: |_s, env| {
    let key = ["downloadHistory", "history", "fileHistory"]
        .into_iter()
        .find(|k| env.body.contains_key(*k))
        .unwrap_or("history");
    Ok(env.field::<Option<Vec<serde_json::Value>>>(key, "file history")?.unwrap_or_default())
});

/// `DELETE /package/{id}/directory/{dirId}/file/{fileId}/` — delete a file.
/// For regular packages, pass the package's root directory.
#[derive(Debug, Clone)]
pub struct DeleteFile {
    /// The package.
    pub package_id: PackageId,
    /// The containing directory (root for regular packages).
    pub directory_id: DirectoryId,
    /// The file.
    pub file_id: FileId,
}

endpoint!(DeleteFile => (), Method::Delete,
    |s| format!(
        "/package/{}/directory/{}/file/{}/",
        seg(s.package_id.as_str()), seg(s.directory_id.as_str()), seg(s.file_id.as_str())
    ),
    decode: |_s, env| Ok(()));

/// `POST /package/{id}/directory/{targetDirId}/file/{fileId}` — move a file.
#[derive(Debug, Clone)]
pub struct MoveFile {
    /// The workspace.
    pub package_id: PackageId,
    /// Destination directory.
    pub target_directory_id: DirectoryId,
    /// The file.
    pub file_id: FileId,
}

endpoint!(MoveFile => (), Method::Post,
    |s| format!(
        "/package/{}/directory/{}/file/{}",
        seg(s.package_id.as_str()), seg(s.target_directory_id.as_str()), seg(s.file_id.as_str())
    ),
    decode: |_s, env| Ok(()));

#[cfg(test)]
mod tests {
    use super::*;

    fn json(body: &str) -> HttpResponse {
        HttpResponse {
            status: 200,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn create_file_reads_message_or_field() {
        let ep = CreateFile {
            package_id: PackageId::new("P"),
            file_name: "a.pdf".into(),
            file_size: 10,
            parts: 1,
            directory_id: None,
            upload_type: "JAVA_API".into(),
        };
        assert_eq!(
            ep.decode(&json(r#"{"response":"SUCCESS","message":"F1"}"#))
                .unwrap()
                .as_str(),
            "F1"
        );
        assert_eq!(
            ep.decode(&json(
                r#"{"response":"SUCCESS","message":"x","fileId":"F2"}"#
            ))
            .unwrap()
            .as_str(),
            "F2"
        );
        assert_eq!(
            ep.body().signed_part(),
            r#"{"filename":"a.pdf","filesize":10,"parts":1,"uploadType":"JAVA_API"}"#
        );
    }

    #[test]
    fn upload_segment_part_is_string() {
        let ep = UploadSegment {
            package_id: PackageId::new("P"),
            file_id: FileId::new("F"),
            part: 3,
            file_name: "a".into(),
            data: vec![1, 2, 3],
            directory_id: None,
            upload_type: "JAVA_API".into(),
        };
        assert_eq!(
            ep.body().signed_part(),
            r#"{"filePart":"3","uploadType":"JAVA_API"}"#
        );
    }

    #[test]
    fn download_segment_binary_or_error() {
        let ep = DownloadSegment {
            package_id: PackageId::new("P"),
            directory_id: None,
            file_id: FileId::new("F"),
            part: 1,
            checksum: "c".into(),
            password: None,
            api: "JAVA_API".into(),
        };
        let bin = HttpResponse {
            status: 200,
            headers: vec![("content-type".into(), "application/octet-stream".into())],
            body: vec![9, 9],
        };
        assert_eq!(ep.decode(&bin).unwrap(), vec![9, 9]);
        let err = ep
            .decode(&json(r#"{"response":"PASSWORD_REQUIRED","message":"pw"}"#))
            .unwrap_err();
        assert_eq!(
            err.api_response(),
            Some(&sendsafely_models::ApiResponse::PasswordRequired)
        );
    }

    #[test]
    fn urls_decode() {
        let ep = GetDownloadUrls {
            package_id: PackageId::new("P"),
            directory_id: Some(DirectoryId::new("D")),
            file_id: FileId::new("F"),
            start_segment: 1,
            end_segment: 2,
            checksum: "c".into(),
            force_proxy: false,
            password: None,
        };
        assert_eq!(ep.path(), "/package/P/directory/D/file/F/download-urls/");
        let urls = ep
            .decode(&json(
                r#"{"response":"SUCCESS","downloadUrls":[{"part":1,"url":"https://s3/1"},{"part":2,"url":"https://s3/2"}]}"#,
            ))
            .unwrap();
        assert_eq!(urls.len(), 2);
        assert_eq!(urls[1].part, 2);
    }
}
