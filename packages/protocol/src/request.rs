//! Requests, responses, and the [`Endpoint`] abstraction.

use std::fmt;

use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use time::OffsetDateTime;
use time::macros::format_description;

use crate::{Credentials, Envelope, ProtocolError, SDK_VERSION};

/// An HTTP method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Method {
    /// `GET`
    Get,
    /// `POST`
    Post,
    /// `PUT`
    Put,
    /// `DELETE`
    Delete,
}

impl Method {
    /// The method name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
        }
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The API family an endpoint belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ApiBase {
    /// The signed REST API: `/api/v2.0`.
    #[default]
    Api,
    /// Anonymous Dropzone API: `/drop-zone/v2.0`.
    DropZone,
    /// Unauthenticated key-generation API: `/auth-api`.
    AuthApi,
}

impl ApiBase {
    /// The path prefix.
    #[must_use]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Api => "/api/v2.0",
            Self::DropZone => "/drop-zone/v2.0",
            Self::AuthApi => "/auth-api",
        }
    }
}

/// An endpoint's request body.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum RequestBody {
    /// No body.
    #[default]
    None,
    /// A JSON document (signed verbatim).
    Json(String),
    /// The proxy upload's `multipart/form-data`: a `requestData` JSON part
    /// (which is what gets signed) and the encrypted segment as `textFile`.
    Multipart {
        /// The `requestData` JSON.
        request_data: String,
        /// The file name reported for the `textFile` part.
        file_name: String,
        /// The encrypted segment bytes.
        data: Vec<u8>,
    },
}

impl RequestBody {
    /// Serialize a value as a JSON body.
    #[must_use]
    pub fn json(value: &serde_json::Value) -> Self {
        Self::Json(value.to_string())
    }

    /// The string covered by the request signature.
    #[must_use]
    pub fn signed_part(&self) -> &str {
        match self {
            Self::None => "",
            Self::Json(json) => json,
            Self::Multipart { request_data, .. } => request_data,
        }
    }
}

/// A transport-agnostic HTTP request.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// The method.
    pub method: Method,
    /// The absolute URL.
    pub url: String,
    /// Header name/value pairs.
    pub headers: Vec<(String, String)>,
    /// The raw body.
    pub body: Vec<u8>,
}

impl HttpRequest {
    /// An unsigned request to an absolute URL (presigned S3 URLs).
    #[must_use]
    pub fn raw(method: Method, url: impl Into<String>, body: Vec<u8>) -> Self {
        Self {
            method,
            url: url.into(),
            headers: Vec::new(),
            body,
        }
    }

    /// The first header value with the given (case-insensitive) name.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Presigned URLs carry credentials in their query; never print them.
        let url = self.url.split('?').next().unwrap_or_default();
        let headers: Vec<_> = self
            .headers
            .iter()
            .map(|(k, v)| {
                let sensitive = k.eq_ignore_ascii_case("authorization")
                    || k.eq_ignore_ascii_case("ss-request-signature");
                (
                    k.as_str(),
                    if sensitive { "<redacted>" } else { v.as_str() },
                )
            })
            .collect();
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("url", &url)
            .field("headers", &headers)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// A transport-agnostic HTTP response.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HttpResponse {
    /// Status code.
    pub status: u16,
    /// Header name/value pairs.
    pub headers: Vec<(String, String)>,
    /// The full body.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// The first header value with the given (case-insensitive) name.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// The `Content-Type` header.
    #[must_use]
    pub fn content_type(&self) -> Option<&str> {
        self.header("content-type")
    }

    /// Whether the status is 2xx.
    #[must_use]
    pub const fn is_success(&self) -> bool {
        self.status >= 200 && self.status < 300
    }

    /// Whether the body is raw binary (`application/octet-stream`).
    #[must_use]
    pub fn is_binary(&self) -> bool {
        self.content_type().is_some_and(|ct| {
            let ct = ct.to_ascii_lowercase();
            ct.contains("octet-stream") || ct.starts_with("binary/")
        })
    }
}

/// A SendSafely API operation.
pub trait Endpoint {
    /// The decoded result.
    type Output;

    /// The HTTP method.
    fn method(&self) -> Method;

    /// The path relative to the API base, e.g. `/package/ABCD-1234/`.
    /// Path segments must already be encoded (see [`seg`]).
    fn path(&self) -> String;

    /// The API family.
    fn base(&self) -> ApiBase {
        ApiBase::Api
    }

    /// Query parameters (not covered by the signature).
    fn query(&self) -> Vec<(&'static str, String)> {
        Vec::new()
    }

    /// The request body.
    fn body(&self) -> RequestBody {
        RequestBody::None
    }

    /// Decode a successful envelope into the output.
    ///
    /// # Errors
    ///
    /// * [`ProtocolError::Decode`] if the payload has an unexpected shape
    fn decode_envelope(&self, envelope: Envelope) -> Result<Self::Output, ProtocolError>;

    /// Decode a raw response. The default parses the envelope, requires a
    /// success status, and delegates to [`Endpoint::decode_envelope`].
    ///
    /// # Errors
    ///
    /// * [`ProtocolError`] for API failures and malformed bodies
    fn decode(&self, response: &HttpResponse) -> Result<Self::Output, ProtocolError> {
        let envelope = Envelope::parse(response)?.ensure_success()?;
        self.decode_envelope(envelope)
    }
}

/// Characters encoded in a path segment.
const SEGMENT: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'{')
    .add(b'}')
    .add(b'\\')
    .add(b'^')
    .add(b'|');

/// Percent-encode a value for use as a single path segment.
#[must_use]
pub fn seg(value: &str) -> String {
    utf8_percent_encode(value, SEGMENT).to_string()
}

/// Per-request inputs that are not part of the endpoint.
#[derive(Debug, Clone)]
pub struct RequestContext<'a> {
    /// Base URL, e.g. `https://app.sendsafely.com` (no trailing slash needed).
    pub host: &'a str,
    /// Credentials.
    pub credentials: &'a Credentials,
    /// The `ss-request-timestamp` value (see [`format_timestamp`]).
    pub timestamp: &'a str,
    /// Optional `ss-client-version` header value.
    pub client_version: Option<&'a str>,
    /// Optional `ss-request-api` header value.
    pub request_api: Option<&'a str>,
}

/// Format a timestamp the way SendSafely expects: `yyyy-MM-ddTHH:mm:ss+0000` (UTC).
#[must_use]
pub fn format_timestamp(at: OffsetDateTime) -> String {
    let utc = at.to_offset(time::UtcOffset::UTC);
    let format = format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]+0000");
    utc.format(&format).unwrap_or_default()
}

/// Build a signed HTTP request for an endpoint.
#[must_use]
pub fn build_request<E: Endpoint + ?Sized>(ctx: &RequestContext<'_>, endpoint: &E) -> HttpRequest {
    let base = endpoint.base();
    let signed_path = format!("{}{}", base.prefix(), endpoint.path());
    let mut url = format!("{}{signed_path}", ctx.host.trim_end_matches('/'));
    let query = endpoint.query();
    if !query.is_empty() {
        url.push('?');
        let pairs: Vec<String> = query
            .iter()
            .map(|(k, v)| format!("{k}={}", seg(v)))
            .collect();
        url.push_str(&pairs.join("&"));
    }

    let body = endpoint.body();
    let mut headers = vec![("ss-sdk-version".to_owned(), SDK_VERSION.to_owned())];
    if let Some(version) = ctx.client_version {
        headers.push(("ss-client-version".to_owned(), version.to_owned()));
    }
    if let Some(api) = ctx.request_api {
        headers.push(("ss-request-api".to_owned(), api.to_owned()));
    }

    match ctx.credentials {
        Credentials::ApiKey { key, secret } => {
            let signature = sendsafely_crypto::sign_request(
                key,
                secret,
                &signed_path,
                ctx.timestamp,
                body.signed_part(),
            );
            headers.push(("ss-api-key".to_owned(), key.clone()));
            headers.push(("ss-request-timestamp".to_owned(), ctx.timestamp.to_owned()));
            headers.push(("ss-request-signature".to_owned(), signature));
        }
        Credentials::Bearer(token) => {
            headers.push((
                "Authorization".to_owned(),
                format!("Bearer {}", token.as_str()),
            ));
        }
        Credentials::Dropzone(id) => {
            headers.push(("ss-api-key".to_owned(), id.to_string()));
        }
        Credentials::Anonymous => {}
    }

    let bytes = match body {
        RequestBody::None => Vec::new(),
        RequestBody::Json(json) => {
            headers.push(("Content-Type".to_owned(), "application/json".to_owned()));
            json.into_bytes()
        }
        RequestBody::Multipart {
            request_data,
            file_name,
            data,
        } => {
            let boundary = format!(
                "----sendsafely-rust-{}",
                ctx.timestamp.replace([':', '+', '-'], "")
            );
            headers.push((
                "Content-Type".to_owned(),
                format!("multipart/form-data; boundary={boundary}"),
            ));
            multipart(&boundary, &request_data, &file_name, &data)
        }
    };

    HttpRequest {
        method: endpoint.method(),
        url,
        headers,
        body: bytes,
    }
}

fn multipart(boundary: &str, request_data: &str, file_name: &str, data: &[u8]) -> Vec<u8> {
    let safe_name: String = file_name
        .chars()
        .map(|c| if c == '"' || c.is_control() { '_' } else { c })
        .collect();
    let mut out = Vec::with_capacity(data.len() + request_data.len() + 512);
    out.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"requestData\"\r\n\
             Content-Type: text/plain; charset=UTF-8\r\n\r\n{request_data}\r\n"
        )
        .as_bytes(),
    );
    out.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"textFile\"; filename=\"{safe_name}\"\r\n\
             Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: binary\r\n\r\n"
        )
        .as_bytes(),
    );
    out.extend_from_slice(data);
    out.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    out
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;

    struct Probe;

    impl Endpoint for Probe {
        type Output = ();
        fn method(&self) -> Method {
            Method::Put
        }
        fn path(&self) -> String {
            "/package/".to_owned()
        }
        fn query(&self) -> Vec<(&'static str, String)> {
            vec![("rowIndex", "0".into())]
        }
        fn body(&self) -> RequestBody {
            RequestBody::Json(r#"{"vdr":false}"#.into())
        }
        fn decode_envelope(&self, _: Envelope) -> Result<(), ProtocolError> {
            Ok(())
        }
    }

    #[test]
    fn timestamp_format() {
        assert_eq!(
            format_timestamp(datetime!(2014-01-14 22:24:00 UTC)),
            "2014-01-14T22:24:00+0000"
        );
        assert_eq!(
            format_timestamp(datetime!(2014-01-14 17:24:00 -5)),
            "2014-01-14T22:24:00+0000"
        );
    }

    #[test]
    fn signed_request_shape() {
        let creds = Credentials::api_key("key", "secret");
        let ctx = RequestContext {
            host: "https://demo.sendsafely.com/",
            credentials: &creds,
            timestamp: "2014-01-14T22:24:00+0000",
            client_version: Some("test/1"),
            request_api: None,
        };
        let req = build_request(&ctx, &Probe);
        assert_eq!(req.method, Method::Put);
        assert_eq!(
            req.url,
            "https://demo.sendsafely.com/api/v2.0/package/?rowIndex=0"
        );
        assert_eq!(req.header("ss-api-key"), Some("key"));
        // Signature excludes the query string (vector from Python).
        assert_eq!(
            req.header("ss-request-signature"),
            Some("b1eca3f2e2144bbb993fb0f671b6b6580a69922afb70e84edef4b411d1919219")
        );
        assert_eq!(req.header("content-type"), Some("application/json"));
        assert_eq!(req.header("ss-client-version"), Some("test/1"));
        assert_eq!(req.body, br#"{"vdr":false}"#);
        assert!(!format!("{req:?}").contains("b1eca3"));
    }

    #[test]
    fn bearer_and_dropzone_headers() {
        let creds = Credentials::bearer("tok");
        let ctx = RequestContext {
            host: "https://h",
            credentials: &creds,
            timestamp: "t",
            client_version: None,
            request_api: Some("RUST_API"),
        };
        let req = build_request(&ctx, &Probe);
        assert_eq!(req.header("authorization"), Some("Bearer tok"));
        assert_eq!(req.header("ss-request-signature"), None);
        assert_eq!(req.header("ss-request-api"), Some("RUST_API"));
    }

    #[test]
    fn segments_are_encoded() {
        assert_eq!(seg("a b/c"), "a%20b%2Fc");
        assert_eq!(seg("user@example.com"), "user@example.com");
    }
}
