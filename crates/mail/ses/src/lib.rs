//! The email transport of pqauth for the API v2 of AWS SES (ADP-18).
//!
//! [`SesTransport`] sends each email with one `POST /v2/email/outbound-emails` to
//! `email.<region>.amazonaws.com` through the [`HttpClient`] port. Join it with a renderer
//! in a `pqauth_mail::EmailMailer`.
//!
//! - The request uses `Content.Simple`, thus MIME is not necessary.
//! - The API has no idempotency field. Thus a retry after a timeout can send a second email.
//! - One email has exactly one recipient.
//! - `pqauth-aws-sigv4` signs the request. The signing name is `ses`. The service model of
//!   botocore gives this name, but no request to the real service confirmed it (ADP-18).
//! - The IAM action is `ses:SendEmail`.
//! - The host is the public endpoint of the region, and the request keeps the default source
//!   of a URL. Thus the HTTP client does the address check (ADP-7). The client refuses the
//!   host if a VPC endpoint with private DNS gives it a private address.
//! - On Workers, the HTTP client cannot do the address check. Thus put the host of the region in
//!   the list of the trusted hosts of `pqauth_workers::FetchClient`. Its form is
//!   `email.<region>.amazonaws.com`. Example: `email.eu-west-1.amazonaws.com`.
//!
//! The application supplies the credentials through [`CredentialsSource`]. pqauth does not
//! discover credentials and does not read credential files (CRY-13).
//!
//! The crate writes nothing to a log. An [`OutboundRequest`] can contain the session token,
//! and it contains the body of the email. Do not write a request to a log in your HTTP
//! client.

use core::fmt;
use std::sync::Arc;

use pqauth_aws_sigv4::{Payload, Request, SigningParams, sign};
use pqauth_core::mail::DeliveryError;
use pqauth_core::ports::{
    BoxFuture, Clock, HttpClient, MaybeSend, MaybeSync, OutboundMethod, OutboundRequest,
    OutboundResponse, UrlSource,
};
use pqauth_mail::connector::{
    ConnectorConfigError, Sender, check_status, http_error, recipient, single_line,
};
use pqauth_mail::{EmailTransport, Envelope, RenderedEmail};
use pqauth_types::Timestamp;
use serde_json::{Value, json};

pub use pqauth_aws_sigv4::Credentials;

/// The path of the action `SendEmail`.
const PATH: &str = "/v2/email/outbound-emails";

/// The signing name of SES.
const SERVICE: &str = "ses";

/// The start of each region that has its endpoint in a domain other than `amazonaws.com`:
/// China, the isolated partitions and the European Sovereign Cloud.
const OTHER_DOMAINS: [&str; 4] = ["cn-", "us-iso", "eu-iso", "eusc-"];

/// Supplies the AWS credentials (CRY-13). The application implements this trait.
///
/// The connector calls it one time for each email, and it keeps no credentials. Thus the
/// source can give new temporary credentials with a session token at each call. Keep
/// temporary credentials in the source until they are almost at the end of their life.
///
/// This source gives the same credentials at each call:
///
/// ```
/// use pqauth_core::ports::BoxFuture;
/// use pqauth_mail_ses::{Credentials, CredentialsError, CredentialsSource};
/// use pqauth_types::Secret;
///
/// struct FixedCredentials {
///     access_key_id: String,
///     secret_access_key: Secret<String>,
/// }
///
/// impl CredentialsSource for FixedCredentials {
///     fn credentials(&self) -> BoxFuture<'_, Result<Credentials, CredentialsError>> {
///         Box::pin(async {
///             Ok(Credentials::new(
///                 &self.access_key_id,
///                 Secret::new(self.secret_access_key.expose_secret().clone()),
///             ))
///         })
///     }
/// }
/// ```
pub trait CredentialsSource: MaybeSend + MaybeSync {
    /// Gives the credentials that sign the subsequent request.
    fn credentials(&self) -> BoxFuture<'_, Result<Credentials, CredentialsError>>;
}

/// The source cannot supply credentials at this time.
///
/// The error has no details, because details can contain a secret. The connector returns
/// [`DeliveryError::Temporary`] for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialsError;

impl fmt::Display for CredentialsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the source cannot supply AWS credentials")
    }
}

impl std::error::Error for CredentialsError {}

/// Sends each email through the API v2 of AWS SES (ADP-18).
///
/// The `Debug` form does not show credentials. The transport does not keep them.
pub struct SesTransport {
    http: Arc<dyn HttpClient>,
    clock: Arc<dyn Clock>,
    credentials: Arc<dyn CredentialsSource>,
    region: String,
    sender: Sender,
}

impl SesTransport {
    /// Makes a transport for one AWS region, for example `eu-west-1`.
    ///
    /// The time of each signature comes from `clock`.
    ///
    /// SES permits only ASCII characters in the sender. For a different name, give the
    /// encoded word of RFC 2047 to [`Sender::with_name`].
    ///
    /// # Errors
    ///
    /// - [`ConnectorConfigError::Region`] if `region` is not one DNS label of lowercase
    ///   ASCII letters, digits and hyphens. The region goes into the host name.
    /// - [`ConnectorConfigError::Region`] if the endpoint of the region is not in
    ///   `amazonaws.com`. These are the regions of China, of the isolated partitions and of
    ///   the European Sovereign Cloud.
    /// - [`ConnectorConfigError::SenderName`] if the sender name is not ASCII.
    pub fn new(
        http: Arc<dyn HttpClient>,
        clock: Arc<dyn Clock>,
        credentials: Arc<dyn CredentialsSource>,
        region: &str,
        sender: Sender,
    ) -> Result<Self, ConnectorConfigError> {
        if !is_dns_label(region) || OTHER_DOMAINS.iter().any(|start| region.starts_with(start)) {
            return Err(ConnectorConfigError::Region);
        }
        if !sender.name().is_none_or(str::is_ascii) {
            return Err(ConnectorConfigError::SenderName);
        }
        Ok(Self {
            http,
            clock,
            credentials,
            region: region.to_owned(),
            sender,
        })
    }

    /// Makes the JSON body for one email.
    fn body(&self, envelope: &Envelope, email: &RenderedEmail) -> Result<Vec<u8>, DeliveryError> {
        let content = |text: &str| json!({"Charset": "UTF-8", "Data": text});
        let mut parts = json!({"Text": content(&email.text)});
        if let (Some(html), Some(fields)) = (&email.html, parts.as_object_mut()) {
            fields.insert("Html".to_owned(), content(html));
        }
        let body = json!({
            "FromEmailAddress": self.sender.mailbox(),
            "Destination": {"ToAddresses": [recipient(envelope)?]},
            "Content": {"Simple": {
                "Subject": content(&single_line(&email.subject)),
                "Body": parts,
            }},
        });
        Ok(body.to_string().into_bytes())
    }

    /// Makes the signed request. An error here is permanent: the clock or the credentials
    /// have a value that the connector cannot sign or send.
    fn request(
        &self,
        body: Vec<u8>,
        credentials: &Credentials,
    ) -> Result<OutboundRequest, DeliveryError> {
        let host = format!("email.{}.amazonaws.com", self.region);
        let own_headers = [
            ("host", host.as_str()),
            ("content-type", "application/json"),
        ];
        let signed = sign(
            &Request {
                method: "POST",
                path: PATH,
                query: "",
                headers: &own_headers,
                payload: Payload::Bytes(&body),
            },
            &SigningParams {
                region: &self.region,
                service: SERVICE,
                time: now(&*self.clock).ok_or(DeliveryError::Permanent)?,
                content_sha256_header: false,
            },
            credentials,
        )
        .map_err(|_| DeliveryError::Permanent)?;
        // The signer does not examine the access key identifier and the session token.
        let is_valid = |byte: u8| byte == b' ' || byte.is_ascii_graphic();
        if !signed.iter().all(|(_, value)| value.bytes().all(is_valid)) {
            return Err(DeliveryError::Permanent);
        }
        Ok(OutboundRequest {
            method: OutboundMethod::Post,
            url: format!("https://{host}{PATH}"),
            headers: own_headers
                .into_iter()
                .chain(signed.iter())
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .collect(),
            body,
            url_source: UrlSource::Outside,
        })
    }
}

impl fmt::Debug for SesTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SesTransport")
            .field("region", &self.region)
            .field("sender", &self.sender)
            .finish_non_exhaustive()
    }
}

impl EmailTransport for SesTransport {
    fn send<'a>(
        &'a self,
        envelope: &'a Envelope,
        email: &'a RenderedEmail,
    ) -> BoxFuture<'a, Result<(), DeliveryError>> {
        Box::pin(async move {
            let body = self.body(envelope, email)?;
            let credentials = self
                .credentials
                .credentials()
                .await
                .map_err(|CredentialsError| DeliveryError::Temporary)?;
            let request = self.request(body, &credentials)?;
            let response = self.http.send(request).await.map_err(http_error)?;
            check_response(&response)
        })
    }
}

/// Gives `true` for a label of 1 to 63 lowercase ASCII letters, digits and hyphens, with no
/// hyphen at its start or its end.
fn is_dns_label(text: &str) -> bool {
    let is_valid = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-';
    (1..=63).contains(&text.len())
        && text.bytes().all(is_valid)
        && !text.starts_with('-')
        && !text.ends_with('-')
}

/// Reads the time of a signature from the clock port.
fn now(clock: &dyn Clock) -> Option<Timestamp> {
    Timestamp::from_unix_micros(i64::try_from(clock.now().as_micros()).ok()?).ok()
}

/// Examines the response of SES. A retry can help after two errors that have a permanent
/// status:
///
/// - `ThrottlingException` with the status 400 is a rate limit.
/// - `ExpiredTokenException` or `ExpiredToken`, usually with the status 403, is a session
///   token at the end of its life. A retry gets new credentials from the source.
fn check_response(response: &OutboundResponse) -> Result<(), DeliveryError> {
    if matches!(
        (response.status, error_type(response).as_deref()),
        (400, Some("ThrottlingException"))
            | (400 | 403, Some("ExpiredTokenException" | "ExpiredToken"))
    ) {
        return Err(DeliveryError::Temporary);
    }
    check_status(response.status)
}

/// Gives the name of the error in a response, with the rules of the AWS restJson1 protocol.
/// The name is in the header `x-amzn-errortype`, or in the field `__type` or `code` of the
/// body. A namespace can come before the name with `#`, and a URL after it with `:`.
fn error_type(response: &OutboundResponse) -> Option<String> {
    let header = response
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("x-amzn-errortype"))
        .map(|(_, value)| value.clone());
    let value = header.or_else(|| {
        let body: Value = serde_json::from_slice(&response.body).ok()?;
        let field = body.get("__type").or_else(|| body.get("code"))?;
        field.as_str().map(str::to_owned)
    })?;
    let name = value.split(':').next()?;
    let name = name.split_once('#').map_or(name, |(_, name)| name);
    Some(name.trim().to_owned())
}
