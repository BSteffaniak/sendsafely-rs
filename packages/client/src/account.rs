//! Account, organization, and API-key generation.

use sendsafely_models::{EnterpriseInfo, RecipientHistoryEntry, UserInfo};
use sendsafely_protocol::endpoints::auth::{CompleteTwoFactor, GenerateApiKey, GenerateKeyOutcome};
use sendsafely_protocol::endpoints::config::{
    GetEnterpriseInfo, GetRecipientHistory, GetUserInformation, VerifyCredentials, VerifyVersion,
};
use sendsafely_transport::Transport;
use zeroize::Zeroizing;

use crate::{Client, Result};

impl<T: Transport> Client<T> {
    /// Verify the credentials; returns the authenticated email.
    ///
    /// # Errors
    ///
    /// * [`crate::Error::Api`] with `AUTHENTICATION_FAILED` for bad credentials
    pub async fn verify_credentials(&self) -> Result<String> {
        self.call(&VerifyCredentials).await
    }

    /// Check whether a client version is still supported by the server.
    ///
    /// # Errors
    ///
    /// * [`crate::Error`] for API or network failures
    pub async fn verify_version(&self, api: &str, version: &str) -> Result<String> {
        self.call(&VerifyVersion {
            api: api.to_owned(),
            version: version.to_owned(),
        })
        .await
    }

    /// Information about the authenticated user.
    ///
    /// # Errors
    ///
    /// * [`crate::Error`] for API or network failures
    pub async fn user_info(&self) -> Result<UserInfo> {
        self.call(&GetUserInformation).await
    }

    /// Organization settings.
    ///
    /// # Errors
    ///
    /// * [`crate::Error`] for API or network failures
    pub async fn enterprise_info(&self) -> Result<EnterpriseInfo> {
        self.call(&GetEnterpriseInfo).await
    }

    /// Packages previously sent to a recipient.
    ///
    /// # Errors
    ///
    /// * [`crate::Error`] for API or network failures
    pub async fn recipient_history(&self, email: &str) -> Result<Vec<RecipientHistoryEntry>> {
        self.call(&GetRecipientHistory {
            email: email.to_owned(),
        })
        .await
    }

    /// Exchange an email and password for an API key. Use an anonymous
    /// client (no credentials). May require a second, SMS-based step.
    ///
    /// # Errors
    ///
    /// * [`crate::Error::Api`] with `AUTHENTICATION_FAILED` for bad credentials
    pub async fn generate_api_key(
        &self,
        email: &str,
        password: &str,
        key_description: &str,
    ) -> Result<GenerateKeyOutcome> {
        self.call_once(&GenerateApiKey {
            email: email.to_owned(),
            password: Zeroizing::new(password.to_owned()),
            key_description: key_description.to_owned(),
        })
        .await
    }

    /// Complete API-key generation with the SMS code.
    ///
    /// # Errors
    ///
    /// * [`crate::Error::Api`] if the code is wrong or expired
    pub async fn complete_two_factor(
        &self,
        validation_token: &str,
        sms_code: &str,
        key_description: &str,
    ) -> Result<GenerateKeyOutcome> {
        self.call_once(&CompleteTwoFactor {
            validation_token: validation_token.to_owned(),
            sms_code: sms_code.trim().to_owned(),
            key_description: key_description.to_owned(),
        })
        .await
    }
}
