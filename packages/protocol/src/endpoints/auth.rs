//! API key generation (unauthenticated `/auth-api`).

use std::fmt;

use sendsafely_models::ApiResponse;
use serde_json::json;
use zeroize::Zeroizing;

use crate::{ApiBase, Endpoint, Envelope, HttpResponse, Method, ProtocolError, RequestBody, seg};

/// Newly generated API credentials.
#[derive(Clone, PartialEq, Eq)]
pub struct GeneratedApiKey {
    /// The API key.
    pub api_key: String,
    /// The API secret.
    pub api_secret: Zeroizing<String>,
}

impl fmt::Debug for GeneratedApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedApiKey")
            .field("api_key", &"<redacted>")
            .field("api_secret", &"<redacted>")
            .finish()
    }
}

/// The result of an API-key generation attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenerateKeyOutcome {
    /// Credentials were issued.
    Generated(GeneratedApiKey),
    /// An SMS code was sent; complete with [`CompleteTwoFactor`] and this token.
    TwoFactorRequired {
        /// The validation token.
        validation_token: String,
    },
}

fn decode_generated(response: &HttpResponse) -> Result<GenerateKeyOutcome, ProtocolError> {
    let envelope = Envelope::parse(response)?;
    match envelope.response {
        ApiResponse::TwoFaRequired => Ok(GenerateKeyOutcome::TwoFactorRequired {
            validation_token: envelope.message,
        }),
        ref r if r.is_success() || matches!(r, ApiResponse::Unknown(s) if s.is_empty()) => {
            let api_key = envelope.string_or_message("apiKey");
            let api_secret: String = envelope
                .field::<Option<String>>("apiSecret", "API secret")?
                .unwrap_or_default();
            if api_key.is_empty() || api_secret.is_empty() {
                return Err(ProtocolError::UnexpectedBody {
                    status: response.status,
                    content_type: response.content_type().unwrap_or("none").to_owned(),
                    snippet: "missing apiKey/apiSecret".to_owned(),
                });
            }
            Ok(GenerateKeyOutcome::Generated(GeneratedApiKey {
                api_key,
                api_secret: Zeroizing::new(api_secret),
            }))
        }
        _ => Err(envelope.into_error()),
    }
}

/// `PUT /auth-api/generate-key/` — exchange email + password for an API key.
#[derive(Clone)]
pub struct GenerateApiKey {
    /// Account email.
    pub email: String,
    /// Account password.
    pub password: Zeroizing<String>,
    /// Description for the new key.
    pub key_description: String,
}

impl fmt::Debug for GenerateApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GenerateApiKey")
            .field("email", &self.email)
            .field("password", &"<redacted>")
            .field("key_description", &self.key_description)
            .finish()
    }
}

impl Endpoint for GenerateApiKey {
    type Output = GenerateKeyOutcome;

    fn method(&self) -> Method {
        Method::Put
    }

    fn path(&self) -> String {
        "/generate-key/".to_owned()
    }

    fn base(&self) -> ApiBase {
        ApiBase::AuthApi
    }

    fn body(&self) -> RequestBody {
        RequestBody::json(&json!({
            "email": self.email,
            "password": self.password.as_str(),
            "keyDescription": self.key_description,
        }))
    }

    fn decode_envelope(&self, envelope: Envelope) -> Result<Self::Output, ProtocolError> {
        Err(envelope.into_error())
    }

    fn decode(&self, response: &HttpResponse) -> Result<Self::Output, ProtocolError> {
        decode_generated(response)
    }
}

/// `POST /auth-api/generate-key/{validationToken}/` — finish 2FA key generation.
#[derive(Debug, Clone)]
pub struct CompleteTwoFactor {
    /// Token from [`GenerateKeyOutcome::TwoFactorRequired`].
    pub validation_token: String,
    /// The SMS code.
    pub sms_code: String,
    /// Description for the new key.
    pub key_description: String,
}

impl Endpoint for CompleteTwoFactor {
    type Output = GenerateKeyOutcome;

    fn method(&self) -> Method {
        Method::Post
    }

    fn path(&self) -> String {
        format!("/generate-key/{}/", seg(&self.validation_token))
    }

    fn base(&self) -> ApiBase {
        ApiBase::AuthApi
    }

    fn body(&self) -> RequestBody {
        RequestBody::json(
            &json!({ "smsCode": self.sms_code, "keyDescription": self.key_description }),
        )
    }

    fn decode_envelope(&self, envelope: Envelope) -> Result<Self::Output, ProtocolError> {
        Err(envelope.into_error())
    }

    fn decode(&self, response: &HttpResponse) -> Result<Self::Output, ProtocolError> {
        decode_generated(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(body: &str) -> HttpResponse {
        HttpResponse {
            status: 200,
            headers: vec![],
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn generate_outcomes() {
        let ep = GenerateApiKey {
            email: "a@b".into(),
            password: Zeroizing::new("pw".into()),
            key_description: "rust".into(),
        };
        assert_eq!(ep.base().prefix(), "/auth-api");
        match ep
            .decode(&resp(
                r#"{"response":"SUCCESS","apiKey":"K","apiSecret":"S"}"#,
            ))
            .unwrap()
        {
            GenerateKeyOutcome::Generated(k) => {
                assert_eq!(k.api_key, "K");
                assert_eq!(k.api_secret.as_str(), "S");
            }
            other @ GenerateKeyOutcome::TwoFactorRequired { .. } => panic!("{other:?}"),
        }
        assert_eq!(
            ep.decode(&resp(r#"{"response":"TWO_FA_REQUIRED","message":"tok"}"#))
                .unwrap(),
            GenerateKeyOutcome::TwoFactorRequired {
                validation_token: "tok".into()
            }
        );
        assert!(
            ep.decode(&resp(
                r#"{"response":"AUTHENTICATION_FAILED","message":"no"}"#
            ))
            .is_err()
        );
        assert!(!format!("{ep:?}").contains("pw"));
    }
}
