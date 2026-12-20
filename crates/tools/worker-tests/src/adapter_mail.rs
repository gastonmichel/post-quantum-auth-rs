//! The email connectors with the HTTP client of the Workers adapter (ADP-7, ADP-18). `fetch` is a
//! fake. Each connector sends only when the application trusts the host of its provider.

use std::sync::Arc;

use pqauth_core::mail::DeliveryError;
use pqauth_core::ports::{BoxFuture, HttpClient};
use pqauth_mail::connector::{ConnectorConfigError, Sender};
use pqauth_mail::{EmailTransport, Envelope, RenderedEmail};
use pqauth_mail_cloudflare::CloudflareTransport;
use pqauth_mail_resend::ResendTransport;
use pqauth_mail_ses::{Credentials, CredentialsError, CredentialsSource, SesTransport};
use pqauth_testkit::TestPorts;
use pqauth_testkit::mail::one_message_of_each_type;
use pqauth_types::Secret;
use pqauth_workers::FetchClient;
use worker::Response;

use crate::adapter_fetch::FakeFetch;
use crate::check::{Check, equal};
use crate::database::message;
use crate::kernel_races::text;
use crate::serve::Context;
use crate::stub::Timers;

/// Sends one email with a client that trusts `hosts`, and gives the URL that `fetch` got.
async fn sent<T: EmailTransport>(
    connector: impl Fn(Arc<dyn HttpClient>, Sender) -> Result<T, ConnectorConfigError>,
    hosts: &[&str],
) -> Check<(Result<(), DeliveryError>, Option<String>)> {
    let _timers = Timers::new()?;
    // The response of Cloudflare must name the recipient. The other connectors read only the status.
    let messages = one_message_of_each_type();
    let envelope = messages.first().and_then(Envelope::of);
    let envelope = envelope.ok_or("the testkit has no message")?;
    let body = serde_json::json!({"success": true, "result": {"queued": [envelope.to.as_str()]}});
    let fetch = FakeFetch::with(Response::from_json(&body).map_err(message)?)?;
    let client = FetchClient::new().with_trusted_hosts(hosts.iter().copied());
    let sender = Sender::new("auth@app.example").map_err(text)?;
    let transport = connector(Arc::new(client), sender).map_err(text)?;
    let email = RenderedEmail {
        subject: "Verify".to_owned(),
        text: "Open https://app.example/link/1".to_owned(),
        html: None,
    };
    let result = transport.send(&envelope, &email).await;
    let url = match fetch.count() {
        0 => None,
        _ => Some(fetch.request()?.url().map_err(message)?.to_string()),
    };
    Ok((result, url))
}

/// Examines a connector: it sends to `url` when the list has only `host`, and it sends nothing when
/// the list is empty.
async fn needs_host<T: EmailTransport>(
    connector: impl Fn(Arc<dyn HttpClient>, Sender) -> Result<T, ConnectorConfigError>,
    host: &str,
    url: &str,
) -> Check {
    let refused = (Err(DeliveryError::Permanent), None);
    equal(&sent(&connector, &[]).await?, &refused)?;
    let expected = (Ok(()), Some(url.to_owned()));
    equal(&sent(&connector, &[host]).await?, &expected)
}

fn key() -> Secret<String> {
    Secret::new("test-key".to_owned())
}

pub(crate) async fn adp_7_adp_18_the_resend_connector_sends_when_its_host_is_trusted(
    _: Context,
) -> Check {
    let connector = |http, sender| ResendTransport::new(http, key(), sender);
    let url = "https://api.resend.com/emails";
    needs_host(connector, "api.resend.com", url).await
}

pub(crate) async fn adp_7_adp_18_the_cloudflare_connector_sends_when_its_host_is_trusted(
    _: Context,
) -> Check {
    let connector = |http, sender| CloudflareTransport::new(http, "account1", key(), sender);
    let url = "https://api.cloudflare.com/client/v4/accounts/account1/email/sending/send";
    needs_host(connector, "api.cloudflare.com", url).await
}

struct FixedCredentials;

impl CredentialsSource for FixedCredentials {
    fn credentials(&self) -> BoxFuture<'_, Result<Credentials, CredentialsError>> {
        Box::pin(async { Ok(Credentials::new("test-id", key())) })
    }
}

pub(crate) async fn adp_7_adp_18_the_ses_connector_sends_when_the_host_of_its_region_is_trusted(
    _: Context,
) -> Check {
    let clock = TestPorts::new().clock;
    let connector = |http, sender| {
        let credentials = Arc::new(FixedCredentials);
        SesTransport::new(
            http,
            Arc::new(clock.clone()),
            credentials,
            "eu-west-1",
            sender,
        )
    };
    let url = "https://email.eu-west-1.amazonaws.com/v2/email/outbound-emails";
    needs_host(connector, "email.eu-west-1.amazonaws.com", url).await
}
