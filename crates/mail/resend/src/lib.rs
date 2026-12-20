//! The email transport of pqauth for Resend (ADP-18).
//!
//! [`ResendTransport`] sends each email with one `POST https://api.resend.com/emails`
//! through the [`HttpClient`] port. Join it with a renderer in a
//! `pqauth_mail::EmailMailer`.
//!
//! - The request has an `Idempotency-Key` header with the identifier of the message.
//!   Resend keeps a key for 24 hours. Thus a retry in this time does not send a second
//!   email.
//! - One email has exactly one recipient.
//! - The URL is fixed, and the request keeps the default source of a URL. Thus the HTTP
//!   client does the address check (ADP-7).
//! - On Workers, the HTTP client cannot do the address check. Thus put this host in the list of
//!   the trusted hosts of `pqauth_workers::FetchClient`: `api.resend.com`.
//!
//! The crate writes nothing to a log. An [`OutboundRequest`] contains the API key and the
//! body of the email. Do not write a request to a log in your HTTP client.

use core::fmt;
use std::sync::Arc;

use pqauth_core::mail::DeliveryError;
use pqauth_core::ports::{
    BoxFuture, HttpClient, OutboundMethod, OutboundRequest, OutboundResponse, UrlSource,
};
use pqauth_mail::connector::{
    ConnectorConfigError, Sender, check_status, http_error, is_header_token, recipient, single_line,
};
use pqauth_mail::{EmailTransport, Envelope, RenderedEmail};
use pqauth_types::Secret;
use serde_json::{Value, json};

/// The endpoint of Resend.
const URL: &str = "https://api.resend.com/emails";

/// The `User-Agent` header. Resend refuses a request that does not have this header.
const USER_AGENT: &str = concat!("pqauth/", env!("CARGO_PKG_VERSION"));

/// Sends each email through Resend (ADP-18).
///
/// The `Debug` form does not show the API key.
pub struct ResendTransport {
    http: Arc<dyn HttpClient>,
    api_key: Secret<String>,
    sender: Sender,
}

impl ResendTransport {
    /// Makes a transport. The application gives the API key, because pqauth reads no
    /// environment variable. An API key with only the permission to send is sufficient.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectorConfigError::ApiKey`] if `api_key` is empty or has a character
    /// that is not visible ASCII, for example a line break at its end.
    pub fn new(
        http: Arc<dyn HttpClient>,
        api_key: Secret<String>,
        sender: Sender,
    ) -> Result<Self, ConnectorConfigError> {
        if !is_header_token(api_key.expose_secret()) {
            return Err(ConnectorConfigError::ApiKey);
        }
        Ok(Self {
            http,
            api_key,
            sender,
        })
    }

    /// Makes the request for one email.
    fn request(
        &self,
        envelope: &Envelope,
        email: &RenderedEmail,
    ) -> Result<OutboundRequest, DeliveryError> {
        let mut body = json!({
            "from": self.sender.mailbox(),
            "to": recipient(envelope)?,
            "subject": single_line(&email.subject),
            "text": email.text,
        });
        if let (Some(html), Some(fields)) = (&email.html, body.as_object_mut()) {
            fields.insert("html".to_owned(), json!(html));
        }
        let header = |name: &str, value: String| (name.to_owned(), value);
        Ok(OutboundRequest {
            method: OutboundMethod::Post,
            url: URL.to_owned(),
            headers: vec![
                header(
                    "authorization",
                    format!("Bearer {}", self.api_key.expose_secret()),
                ),
                header("content-type", "application/json".to_owned()),
                header("user-agent", USER_AGENT.to_owned()),
                header("idempotency-key", envelope.message_id.to_string()),
            ],
            body: body.to_string().into_bytes(),
            url_source: UrlSource::Outside,
        })
    }
}

impl fmt::Debug for ResendTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResendTransport")
            .field("api_key", &self.api_key)
            .field("sender", &self.sender)
            .finish_non_exhaustive()
    }
}

impl EmailTransport for ResendTransport {
    fn send<'a>(
        &'a self,
        envelope: &'a Envelope,
        email: &'a RenderedEmail,
    ) -> BoxFuture<'a, Result<(), DeliveryError>> {
        Box::pin(async move {
            let request = self.request(envelope, email)?;
            let response = self.http.send(request).await.map_err(http_error)?;
            check_response(&response)
        })
    }
}

/// Examines the response of Resend.
///
/// A `409` with the name `concurrent_idempotent_requests` is temporary: the first request
/// with this idempotency key did not complete. Each other `409` is permanent, for example
/// `invalid_idempotent_request`: the key was used before with a different body.
fn check_response(response: &OutboundResponse) -> Result<(), DeliveryError> {
    let in_progress = || {
        serde_json::from_slice::<Value>(&response.body)
            .is_ok_and(|body| body.get("name") == Some(&json!("concurrent_idempotent_requests")))
    };
    if response.status == 409 && in_progress() {
        return Err(DeliveryError::Temporary);
    }
    check_status(response.status)
}
