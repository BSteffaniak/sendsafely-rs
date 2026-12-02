//! The `{ "response": …, "message": …, … }` envelope.

use sendsafely_models::ApiResponse;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::error::snippet;
use crate::{HttpResponse, ProtocolError};

/// A decoded API response envelope.
#[derive(Debug, Clone)]
pub struct Envelope {
    /// The `response` status.
    pub response: ApiResponse,
    /// The `message` field (often carries the payload).
    pub message: String,
    /// The whole JSON object, including `response` and `message`.
    pub body: Map<String, Value>,
}

impl Envelope {
    /// Parse an HTTP response into an envelope.
    ///
    /// # Errors
    ///
    /// * [`ProtocolError::OAuthTokenInvalid`] for HTTP 401 without a JSON envelope
    /// * [`ProtocolError::Http`] for an error status without a JSON body
    /// * [`ProtocolError::UnexpectedBody`] for an empty or non-JSON body
    pub fn parse(response: &HttpResponse) -> Result<Self, ProtocolError> {
        // OAuth challenges are signalled by headers, whatever the body says.
        let challenge = response
            .header("www-authenticate")
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        match response.status {
            401 if challenge.contains("bearer") => return Err(ProtocolError::OAuthTokenInvalid),
            403 if challenge.contains("insufficient_scope") => {
                return Err(ProtocolError::OAuthInsufficientScope);
            }
            503 if response.header("retry-after").is_some() || challenge.contains("bearer") => {
                return Err(ProtocolError::OAuthTemporarilyUnavailable {
                    retry_after: response
                        .header("retry-after")
                        .and_then(|v| v.trim().parse().ok()),
                });
            }
            _ => {}
        }
        let parsed = serde_json::from_slice::<Value>(&response.body)
            .ok()
            .and_then(|v| match v {
                Value::Object(map) => Some(map),
                _ => None,
            });
        let Some(body) = parsed else {
            if response.status == 401 {
                return Err(ProtocolError::OAuthTokenInvalid);
            }
            if response.status >= 400 {
                return Err(ProtocolError::Http {
                    status: response.status,
                    snippet: snippet(&response.body),
                });
            }
            return Err(ProtocolError::UnexpectedBody {
                status: response.status,
                content_type: response.content_type().unwrap_or("none").to_owned(),
                snippet: if response.body.is_empty() {
                    "<empty>".to_owned()
                } else {
                    snippet(&response.body)
                },
            });
        };
        let response_status = body.get("response").and_then(Value::as_str).map_or_else(
            || {
                if response.status >= 400 {
                    ApiResponse::Fail
                } else {
                    ApiResponse::Unknown(String::new())
                }
            },
            ApiResponse::parse,
        );
        let message = match body.get("message") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Null) | None => String::new(),
            Some(other) => other.to_string(),
        };
        Ok(Self {
            response: response_status,
            message,
            body,
        })
    }

    /// Fail unless `response` is a success status.
    ///
    /// An envelope without a `response` field is treated as success when the
    /// HTTP status was 2xx (some endpoints omit it).
    ///
    /// # Errors
    ///
    /// * [`ProtocolError::Api`] for any non-success status
    pub fn ensure_success(self) -> Result<Self, ProtocolError> {
        match &self.response {
            r if r.is_success() => Ok(self),
            ApiResponse::Unknown(s) if s.is_empty() => Ok(self),
            _ => Err(self.into_error()),
        }
    }

    /// Convert this envelope into an [`ProtocolError::Api`].
    #[must_use]
    pub fn into_error(self) -> ProtocolError {
        let errors = self
            .body
            .get("errors")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        ProtocolError::Api {
            response: self.response,
            message: self.message,
            errors,
        }
    }

    /// Deserialize the whole envelope object into `T`.
    ///
    /// # Errors
    ///
    /// * [`ProtocolError::Decode`] if the shape does not match
    pub fn parse_as<T: DeserializeOwned>(&self, what: &'static str) -> Result<T, ProtocolError> {
        serde_json::from_value(Value::Object(self.body.clone()))
            .map_err(|source| ProtocolError::Decode { what, source })
    }

    /// Deserialize one field into `T`; a missing field decodes from `null`.
    ///
    /// # Errors
    ///
    /// * [`ProtocolError::Decode`] if the field does not match
    pub fn field<T: DeserializeOwned>(
        &self,
        key: &str,
        what: &'static str,
    ) -> Result<T, ProtocolError> {
        serde_json::from_value(self.body.get(key).cloned().unwrap_or(Value::Null))
            .map_err(|source| ProtocolError::Decode { what, source })
    }

    /// A string field, falling back to `message` when absent or empty.
    #[must_use]
    pub fn string_or_message(&self, key: &str) -> String {
        match self.body.get(key) {
            Some(Value::String(s)) if !s.is_empty() => s.clone(),
            Some(Value::Number(n)) => n.to_string(),
            _ => self.message.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(status: u16, body: &str) -> HttpResponse {
        HttpResponse {
            status,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn success_and_failure() {
        let e = Envelope::parse(&resp(200, r#"{"response":"SUCCESS","message":"ok","x":1}"#))
            .unwrap()
            .ensure_success()
            .unwrap();
        assert_eq!(e.message, "ok");
        assert_eq!(e.field::<u32>("x", "x").unwrap(), 1);

        let err = Envelope::parse(&resp(
            200,
            r#"{"response":"FAIL","message":"bad","errors":["a","b"]}"#,
        ))
        .unwrap()
        .ensure_success()
        .unwrap_err();
        match err {
            ProtocolError::Api {
                response, errors, ..
            } => {
                assert_eq!(response, ApiResponse::Fail);
                assert_eq!(errors, vec!["a", "b"]);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn non_json_bodies() {
        assert!(matches!(
            Envelope::parse(&resp(200, "")),
            Err(ProtocolError::UnexpectedBody { .. })
        ));
        assert!(matches!(
            Envelope::parse(&resp(502, "<html>bad gateway</html>")),
            Err(ProtocolError::Http { status: 502, .. })
        ));
        assert!(matches!(
            Envelope::parse(&resp(401, "Unauthorized")),
            Err(ProtocolError::OAuthTokenInvalid)
        ));
    }

    #[test]
    fn oauth_challenges() {
        let with = |status, headers: Vec<(&str, &str)>| HttpResponse {
            status,
            headers: headers
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
            body: br#"{"response":"FAIL"}"#.to_vec(),
        };
        assert!(matches!(
            Envelope::parse(&with(
                401,
                vec![("WWW-Authenticate", "Bearer error=\"invalid_token\"")]
            )),
            Err(ProtocolError::OAuthTokenInvalid)
        ));
        assert!(matches!(
            Envelope::parse(&with(
                403,
                vec![(
                    "WWW-Authenticate",
                    "Bearer error=\"insufficient_scope\", scope=\"api:write\""
                )]
            )),
            Err(ProtocolError::OAuthInsufficientScope)
        ));
        assert!(matches!(
            Envelope::parse(&with(503, vec![("Retry-After", "30")])),
            Err(ProtocolError::OAuthTemporarilyUnavailable {
                retry_after: Some(30)
            })
        ));
        assert!(
            Envelope::parse(&with(403, vec![])).is_ok(),
            "plain 403 keeps the envelope"
        );
    }

    #[test]
    fn missing_response_on_2xx_is_success() {
        let e = Envelope::parse(&resp(200, r#"{"packages":[]}"#)).unwrap();
        assert!(e.ensure_success().is_ok());
    }
}
