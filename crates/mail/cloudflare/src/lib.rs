//! The email transport of pqauth for the REST API of Cloudflare Email Sending
//! (ADP-18, ADP-19).
//!
//! [`CloudflareTransport`] sends each email with one
//! `POST /client/v4/accounts/{account_id}/email/sending/send` to `api.cloudflare.com`,
//! through the [`HttpClient`] port. Join it with a renderer in a
//! `pqauth_mail::EmailMailer`.
//!
//! **The product was in beta on 2026-12-09, and its API can change.** This crate uses the
//! documentation of Cloudflare from 2026-12-14.
//!
//! - On Workers, we recommend the binding and not this crate. The Worker then holds no
//!   API token (ADP-19).
//! - The API has no idempotency key. Thus a retry after a timeout can send a second email.
//! - A success response must name the recipient as delivered or queued. If it does not, the
//!   result is not known, and the error is temporary. A retry then can also send a second
//!   email.
//! - One email has exactly one recipient.
//! - The host is fixed, and the request keeps the default source of a URL. Thus the HTTP
//!   client does the address check (ADP-7).
//! - On Workers, the HTTP client cannot do the address check. If you use this crate there, put
//!   this host in the list of the trusted hosts of `pqauth_workers::FetchClient`:
//!   `api.cloudflare.com`.
//!
//! The crate writes nothing to a log. An [`OutboundRequest`] contains the API token and
//! the body of the email. Do not write a request to a log in your HTTP client.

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

/// The error codes of Cloudflare after which a retry can help: an internal error, a rate
/// limit, an authentication service that is not available, and a domain setup that is not
/// complete.
const TEMPORARY_CODES: [u64; 4] = [10002, 10004, 10100, 10206];

/// The lists of a result that show that Cloudflare accepted the email for a recipient.
const ACCEPTED: [&str; 2] = ["delivered", "queued"];

/// The lists of a result that show that Cloudflare rejected a recipient.
const REJECTED: [&str; 2] = ["permanent_bounces", "suppressed_recipients"];

/// Sends each email through the REST API of Cloudflare Email Sending (ADP-19).
///
/// The `Debug` form does not show the API token.
pub struct CloudflareTransport {
    http: Arc<dyn HttpClient>,
    url: String,
    api_token: Secret<String>,
    sender: Sender,
}

impl CloudflareTransport {
    /// Makes a transport. The application gives the API token, because pqauth reads no
    /// environment variable. The permission "Email Sending Write" is sufficient.
    ///
    /// # Errors
    ///
    /// - [`ConnectorConfigError::AccountId`] if `account_id` is empty or has a character
    ///   that is not an ASCII letter or a digit. The identifier goes into the URL.
    /// - [`ConnectorConfigError::ApiKey`] if `api_token` is empty or has a character that
    ///   is not visible ASCII, for example a line break at its end.
    pub fn new(
        http: Arc<dyn HttpClient>,
        account_id: &str,
        api_token: Secret<String>,
        sender: Sender,
    ) -> Result<Self, ConnectorConfigError> {
        let is_valid = |byte: u8| byte.is_ascii_alphanumeric();
        if account_id.is_empty() || !account_id.bytes().all(is_valid) {
            return Err(ConnectorConfigError::AccountId);
        }
        if !is_header_token(api_token.expose_secret()) {
            return Err(ConnectorConfigError::ApiKey);
        }
        Ok(Self {
            http,
            url: format!(
                "https://api.cloudflare.com/client/v4/accounts/{account_id}/email/sending/send"
            ),
            api_token,
            sender,
        })
    }

    /// Makes the request for one email.
    fn request(
        &self,
        envelope: &Envelope,
        email: &RenderedEmail,
    ) -> Result<OutboundRequest, DeliveryError> {
        let address = self.sender.address();
        let from = match self.sender.name() {
            Some(name) => json!({"address": address, "name": name}),
            None => json!(address),
        };
        let mut body = json!({
            "from": from,
            "to": recipient(envelope)?,
            "subject": single_line(&email.subject),
            "text": email.text,
        });
        if let (Some(html), Some(fields)) = (&email.html, body.as_object_mut()) {
            fields.insert("html".to_owned(), json!(html));
        }
        Ok(OutboundRequest {
            method: OutboundMethod::Post,
            url: self.url.clone(),
            headers: vec![
                (
                    "authorization".to_owned(),
                    format!("Bearer {}", self.api_token.expose_secret()),
                ),
                ("content-type".to_owned(), "application/json".to_owned()),
            ],
            body: body.to_string().into_bytes(),
            url_source: UrlSource::Outside,
        })
    }
}

impl fmt::Debug for CloudflareTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudflareTransport")
            .field("url", &self.url)
            .field("api_token", &self.api_token)
            .field("sender", &self.sender)
            .finish_non_exhaustive()
    }
}

impl EmailTransport for CloudflareTransport {
    fn send<'a>(
        &'a self,
        envelope: &'a Envelope,
        email: &'a RenderedEmail,
    ) -> BoxFuture<'a, Result<(), DeliveryError>> {
        Box::pin(async move {
            let request = self.request(envelope, email)?;
            let response = self.http.send(request).await.map_err(http_error)?;
            check_response(&response, recipient(envelope)?)
        })
    }
}

/// Examines the response of Cloudflare: the status, then the body.
///
/// A 2xx response is a success only if its body says so, and if the recipient is in the
/// list `delivered` or `queued`. A rejection of the recipient is permanent. Each other 2xx
/// response that does not say a failure is temporary, because the connector does not know
/// the result. The API has no idempotency key, thus a retry then can send a second email.
fn check_response(response: &OutboundResponse, recipient: &str) -> Result<(), DeliveryError> {
    let body: Value = serde_json::from_slice(&response.body).unwrap_or_default();
    match check_status(response.status) {
        Ok(()) => {}
        Err(DeliveryError::Permanent) if has_temporary_code(&body) => {
            return Err(DeliveryError::Temporary);
        }
        Err(error) => return Err(error),
    }
    match body.get("success").and_then(Value::as_bool) {
        Some(false) if has_temporary_code(&body) => Err(DeliveryError::Temporary),
        Some(false) => Err(DeliveryError::Permanent),
        Some(true) if names(&body, REJECTED, recipient) => Err(DeliveryError::Permanent),
        Some(true) if names(&body, ACCEPTED, recipient) => Ok(()),
        None | Some(true) => Err(DeliveryError::Temporary),
    }
}

/// Gives `true` if an error in the body has a code of [`TEMPORARY_CODES`].
fn has_temporary_code(body: &Value) -> bool {
    body.get("errors")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|error| error.get("code")?.as_u64())
        .any(|code| TEMPORARY_CODES.contains(&code))
}

/// Gives `true` if one of the two lists of the result has the recipient.
///
/// The comparison ignores the case of ASCII letters in the full address. pqauth also looks
/// for an account with the lowercase form of an address, and each request has only one
/// recipient. Thus a change of the case at the provider does not cause a second email.
fn names(body: &Value, lists: [&str; 2], recipient: &str) -> bool {
    lists
        .iter()
        .filter_map(|list| body.get("result")?.get(list)?.as_array())
        .flatten()
        .filter_map(Value::as_str)
        .any(|address| address.eq_ignore_ascii_case(recipient))
}
