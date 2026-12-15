//! The requests and the errors of the Resend connector (ADP-18).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;

use pqauth_core::mail::{DeliveryError, Email};
use pqauth_core::ports::{
    BoxFuture, HttpClient, HttpClientError, OutboundMethod, OutboundRequest, OutboundResponse,
    UrlSource,
};
use pqauth_mail::connector::{ConnectorConfigError, Sender};
use pqauth_mail::{EmailTransport, Envelope, RenderedEmail};
use pqauth_mail_resend::ResendTransport;
use pqauth_testkit::mail::one_message_of_each_type;
use pqauth_testkit::{FakeHttpClient, now_or_never};
use pqauth_types::Secret;
use serde_json::{Value, json};

const URL: &str = "https://api.resend.com/emails";
const API_KEY: &str = "re_test_key";

fn sender() -> Sender {
    Sender::new("auth@example.com")
        .and_then(|sender| sender.with_name("Example App"))
        .unwrap()
}

fn transport(http: impl HttpClient + 'static) -> ResendTransport {
    ResendTransport::new(Arc::new(http), Secret::new(String::from(API_KEY)), sender()).unwrap()
}

fn envelope() -> Envelope {
    Envelope::of(&one_message_of_each_type()[0]).unwrap()
}

fn text_email() -> RenderedEmail {
    RenderedEmail {
        subject: String::from("Verify"),
        text: String::from("Open https://app.example/link/1"),
        html: None,
    }
}

fn answering(status: u16, body: &str) -> FakeHttpClient {
    FakeHttpClient::new().answer(
        OutboundMethod::Post,
        URL,
        OutboundResponse {
            status,
            headers: Vec::new(),
            body: body.as_bytes().to_vec(),
        },
    )
}

fn send(
    http: &FakeHttpClient,
    envelope: &Envelope,
    email: &RenderedEmail,
) -> Result<(), DeliveryError> {
    now_or_never(transport(http.clone()).send(envelope, email)).unwrap()
}

fn body(request: &OutboundRequest) -> Value {
    serde_json::from_slice(&request.body).unwrap()
}

#[test]
fn adp_18_resend_gets_one_post_with_the_exact_headers_and_body() {
    let http = answering(200, r#"{"id":"49a3999c-0ce1-4ea6-ab68-afcd6dc2e794"}"#);
    let envelope = envelope();
    assert_eq!(send(&http, &envelope, &text_email()), Ok(()));

    let requests = http.requests();
    let [request] = requests.as_slice() else {
        panic!("the transport sent {} requests", requests.len());
    };
    assert_eq!(request.method, OutboundMethod::Post);
    assert_eq!(request.url, URL);
    let header = |name: &str, value: &str| (name.to_owned(), value.to_owned());
    assert_eq!(
        request.headers,
        [
            header("authorization", "Bearer re_test_key"),
            header("content-type", "application/json"),
            header("user-agent", concat!("pqauth/", env!("CARGO_PKG_VERSION"))),
            header("idempotency-key", &envelope.message_id.to_string()),
        ]
    );
    assert_eq!(
        body(request),
        json!({
            "from": "Example App <auth@example.com>",
            "to": "ada@example.com",
            "subject": "Verify",
            "text": "Open https://app.example/link/1",
        })
    );
}

#[test]
fn adp_18_resend_gets_the_html_only_if_the_email_has_it() {
    let http = answering(200, "{}");
    let email = RenderedEmail {
        html: Some(String::from("<p>Open</p>")),
        ..text_email()
    };
    send(&http, &envelope(), &email).unwrap();
    send(&http, &envelope(), &text_email()).unwrap();
    assert_eq!(body(&http.requests()[0])["html"], json!("<p>Open</p>"));
    assert_eq!(body(&http.requests()[1]).get("html"), None);
}

#[test]
fn adp_18_the_idempotency_key_of_resend_is_the_same_on_a_retry_only() {
    let http = answering(503, "");
    let first = envelope();
    let second = Envelope::of(&one_message_of_each_type()[1]).unwrap();
    for envelope in [&first, &first, &second] {
        assert_eq!(
            send(&http, envelope, &text_email()),
            Err(DeliveryError::Temporary)
        );
    }
    let keys: Vec<String> = http
        .requests()
        .iter()
        .flat_map(|request| request.headers.clone())
        .filter(|(name, _)| name == "idempotency-key")
        .map(|(_, value)| value)
        .collect();
    assert_eq!(keys.len(), 3);
    assert_eq!(keys[0], keys[1]);
    assert_ne!(keys[0], keys[2]);
}

#[test]
fn adp_7_the_fixed_url_of_resend_gets_the_address_check() {
    let http = answering(200, "{}");
    send(&http, &envelope(), &text_email()).unwrap();
    assert_eq!(http.requests()[0].url_source, UrlSource::Outside);
}

#[test]
fn adp_18_the_status_of_resend_tells_if_a_retry_can_help() {
    for (status, expected) in [
        (200, Ok(())),
        (400, Err(DeliveryError::Permanent)),
        (401, Err(DeliveryError::Permanent)),
        (403, Err(DeliveryError::Permanent)),
        (408, Err(DeliveryError::Temporary)),
        (422, Err(DeliveryError::Permanent)),
        (429, Err(DeliveryError::Temporary)),
        (500, Err(DeliveryError::Temporary)),
        (503, Err(DeliveryError::Temporary)),
    ] {
        let http = answering(
            status,
            r#"{"statusCode":0,"name":"validation_error","message":"m"}"#,
        );
        assert_eq!(
            send(&http, &envelope(), &text_email()),
            expected,
            "{status}"
        );
    }
}

#[test]
fn adp_18_a_conflict_of_resend_is_temporary_only_while_the_first_request_runs() {
    for (body, expected) in [
        (
            r#"{"statusCode":409,"name":"concurrent_idempotent_requests","message":"m"}"#,
            DeliveryError::Temporary,
        ),
        (
            r#"{"statusCode":409,"name":"invalid_idempotent_request","message":"concurrent_idempotent_requests"}"#,
            DeliveryError::Permanent,
        ),
        ("not JSON", DeliveryError::Permanent),
    ] {
        let http = answering(409, body);
        assert_eq!(
            send(&http, &envelope(), &text_email()),
            Err(expected),
            "{body}"
        );
    }
    // The name has this meaning only for the status 409.
    let http = answering(400, r#"{"name":"concurrent_idempotent_requests"}"#);
    assert_eq!(
        send(&http, &envelope(), &text_email()),
        Err(DeliveryError::Permanent)
    );
}

/// An HTTP client that fails with the given error.
struct FailingClient(HttpClientError);

impl HttpClient for FailingClient {
    fn send(
        &self,
        _req: OutboundRequest,
    ) -> BoxFuture<'_, Result<OutboundResponse, HttpClientError>> {
        Box::pin(async { Err(self.0) })
    }
}

#[test]
fn adp_18_an_error_of_the_http_client_becomes_a_delivery_error_of_resend() {
    for (error, expected) in [
        (HttpClientError::Timeout, DeliveryError::Temporary),
        (HttpClientError::Transport, DeliveryError::Temporary),
        (HttpClientError::ForbiddenAddress, DeliveryError::Permanent),
    ] {
        let transport = transport(FailingClient(error));
        assert_eq!(
            now_or_never(transport.send(&envelope(), &text_email())).unwrap(),
            Err(expected),
            "{error:?}"
        );
    }
}

#[test]
fn adp_18_a_hostile_recipient_does_not_reach_resend() {
    let http = answering(200, "{}");
    for address in [
        "eve,ada@example.com",
        "Ada <ada@example.com>",
        "ada@example.com\r\nBcc: eve@example.com",
    ] {
        let mut envelope = envelope();
        envelope.to = Email::new(address);
        assert_eq!(
            send(&http, &envelope, &text_email()),
            Err(DeliveryError::Permanent),
            "{address:?}"
        );
    }
    assert_eq!(http.requests(), []);
}

#[test]
fn adp_18_a_hostile_subject_stays_on_one_line_for_resend() {
    let http = answering(200, "{}");
    let email = RenderedEmail {
        subject: String::from("Join A\r\nBcc: eve@example.com"),
        ..text_email()
    };
    send(&http, &envelope(), &email).unwrap();
    let body = body(&http.requests()[0]);
    assert_eq!(body["subject"], json!("Join A  Bcc: eve@example.com"));
    assert_eq!(body["to"], json!("ada@example.com"));
    let fields: Vec<&String> = body.as_object().unwrap().keys().collect();
    assert_eq!(fields, ["from", "subject", "text", "to"]);
}

#[test]
fn adp_18_resend_refuses_an_api_key_that_a_header_cannot_have() {
    for key in ["", "re_key\n", "re_key\r\nX-Other: 1"] {
        let result = ResendTransport::new(
            Arc::new(FakeHttpClient::new()),
            Secret::new(key.to_owned()),
            sender(),
        );
        assert_eq!(result.err(), Some(ConnectorConfigError::ApiKey), "{key:?}");
    }
}

#[test]
fn pol_8_the_debug_form_of_the_resend_transport_has_no_api_key() {
    let text = format!("{:?}", transport(FakeHttpClient::new()));
    assert!(text.contains("auth@example.com"), "{text}");
    assert!(text.contains("[REDACTED]"), "{text}");
    assert!(!text.contains(API_KEY), "{text}");
}
