//! The requests and the errors of the Cloudflare REST connector (ADP-18, ADP-19).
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
use pqauth_mail_cloudflare::CloudflareTransport;
use pqauth_testkit::mail::one_message_of_each_type;
use pqauth_testkit::{FakeHttpClient, now_or_never};
use pqauth_types::Secret;
use serde_json::{Value, json};

const URL: &str = "https://api.cloudflare.com/client/v4/accounts/0123456789abcdef0123456789abcdef/email/sending/send";
const ACCOUNT: &str = "0123456789abcdef0123456789abcdef";
const API_TOKEN: &str = "cf_test_token";
/// The success response in the documentation of Cloudflare, with addresses of the tests.
const DELIVERED: &str = r#"{"success":true,"errors":[],"messages":[],"result":{"message_id":"<a@example.com>","delivered":["ada@example.com"],"permanent_bounces":[],"queued":[],"suppressed_recipients":[]}}"#;

fn sender() -> Sender {
    Sender::new("auth@example.com").unwrap()
}

fn transport(http: impl HttpClient + 'static, sender: Sender) -> CloudflareTransport {
    let token = Secret::new(String::from(API_TOKEN));
    CloudflareTransport::new(Arc::new(http), ACCOUNT, token, sender).unwrap()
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
    now_or_never(transport(http.clone(), sender()).send(envelope, email)).unwrap()
}

fn result_of(status: u16, body: &str) -> Result<(), DeliveryError> {
    send(&answering(status, body), &envelope(), &text_email())
}

fn body(request: &OutboundRequest) -> Value {
    serde_json::from_slice(&request.body).unwrap()
}

#[test]
fn adp_19_cloudflare_gets_one_post_with_the_exact_headers_and_body() {
    let http = answering(200, DELIVERED);
    assert_eq!(send(&http, &envelope(), &text_email()), Ok(()));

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
            header("authorization", "Bearer cf_test_token"),
            header("content-type", "application/json"),
        ]
    );
    assert_eq!(
        body(request),
        json!({
            "from": "auth@example.com",
            "to": "ada@example.com",
            "subject": "Verify",
            "text": "Open https://app.example/link/1",
        })
    );
}

#[test]
fn adp_19_cloudflare_gets_the_sender_name_in_its_own_field() {
    let http = answering(200, DELIVERED);
    let sender = sender().with_name(r#"A" <eve@example.com>, "B"#).unwrap();
    now_or_never(transport(http.clone(), sender).send(&envelope(), &text_email()))
        .unwrap()
        .unwrap();
    assert_eq!(
        body(&http.requests()[0])["from"],
        json!({"address": "auth@example.com", "name": r#"A" <eve@example.com>, "B"#})
    );
}

#[test]
fn adp_19_cloudflare_gets_the_html_only_if_the_email_has_it() {
    let http = answering(200, DELIVERED);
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
fn adp_7_the_fixed_host_of_cloudflare_gets_the_address_check() {
    let http = answering(200, DELIVERED);
    send(&http, &envelope(), &text_email()).unwrap();
    assert_eq!(http.requests()[0].url_source, UrlSource::Outside);
}

#[test]
fn adp_18_the_status_of_cloudflare_tells_if_a_retry_can_help() {
    for (status, expected) in [
        (400, DeliveryError::Permanent),
        (401, DeliveryError::Permanent),
        (403, DeliveryError::Permanent),
        (404, DeliveryError::Permanent),
        (408, DeliveryError::Temporary),
        (429, DeliveryError::Temporary),
        (500, DeliveryError::Temporary),
        (503, DeliveryError::Temporary),
    ] {
        assert_eq!(result_of(status, "{}"), Err(expected), "{status}");
        // The body of a failure cannot change it into a success.
        assert_eq!(result_of(status, DELIVERED), Err(expected), "{status}");
    }
}

fn failure(code: u32) -> String {
    json!({
        "success": false,
        "errors": [{"code": code, "message": "email.sending.error"}],
        "messages": [],
        "result": null,
    })
    .to_string()
}

#[test]
fn adp_19_a_domain_that_is_not_ready_is_a_temporary_error() {
    assert_eq!(
        result_of(409, &failure(10206)),
        Err(DeliveryError::Temporary)
    );
    assert_eq!(
        result_of(409, &failure(10001)),
        Err(DeliveryError::Permanent)
    );
    assert_eq!(result_of(409, "not JSON"), Err(DeliveryError::Permanent));
}

#[test]
fn adp_19_a_failure_in_a_2xx_response_is_an_error() {
    for (code, expected) in [
        (10002, DeliveryError::Temporary),
        (10004, DeliveryError::Temporary),
        (10100, DeliveryError::Temporary),
        (10206, DeliveryError::Temporary),
        (10001, DeliveryError::Permanent),
        (10003, DeliveryError::Permanent),
        (10204, DeliveryError::Permanent),
        (10205, DeliveryError::Permanent),
    ] {
        assert_eq!(result_of(200, &failure(code)), Err(expected), "{code}");
    }
    assert_eq!(
        result_of(200, r#"{"success":false}"#),
        Err(DeliveryError::Permanent)
    );
}

#[test]
fn adp_19_a_2xx_response_that_does_not_say_success_is_a_temporary_error() {
    for body in ["", "<html></html>", "{}", r#"{"success":"true"}"#, "[]"] {
        assert_eq!(
            result_of(200, body),
            Err(DeliveryError::Temporary),
            "{body:?}"
        );
    }
}

#[test]
fn adp_19_a_recipient_that_cloudflare_rejects_is_a_permanent_error() {
    for list in ["permanent_bounces", "suppressed_recipients"] {
        let mut body: Value = serde_json::from_str(DELIVERED).unwrap();
        body["result"]["delivered"] = json!([]);
        body["result"][list] = json!(["ada@example.com"]);
        assert_eq!(
            result_of(200, &body.to_string()),
            Err(DeliveryError::Permanent),
            "{list}"
        );
    }
    let mut body: Value = serde_json::from_str(DELIVERED).unwrap();
    body["result"]["delivered"] = json!([]);
    body["result"]["queued"] = json!(["ada@example.com"]);
    assert_eq!(result_of(200, &body.to_string()), Ok(()));
}

/// A success response with the given `result` value.
fn success_with(result: &Value) -> String {
    json!({"success": true, "errors": [], "messages": [], "result": result}).to_string()
}

#[test]
fn adp_19_a_success_with_no_recipient_list_is_a_temporary_error() {
    for body in [
        String::from(r#"{"success":true}"#),
        success_with(&Value::Null),
        success_with(&json!({})),
        success_with(&json!({"message_id": "<a@example.com>"})),
    ] {
        assert_eq!(
            result_of(200, &body),
            Err(DeliveryError::Temporary),
            "{body}"
        );
    }
}

#[test]
fn adp_19_a_success_with_four_empty_lists_is_a_temporary_error() {
    let body = success_with(&json!({
        "delivered": [], "permanent_bounces": [], "queued": [], "suppressed_recipients": [],
    }));
    assert_eq!(result_of(200, &body), Err(DeliveryError::Temporary));
}

#[test]
fn adp_19_a_success_with_a_list_of_the_wrong_type_is_a_temporary_error() {
    for result in [
        json!("ada@example.com"),
        json!(["ada@example.com"]),
        json!({"delivered": "ada@example.com"}),
        json!({"delivered": 1}),
        json!({"delivered": {"ada@example.com": true}}),
        json!({"queued": [null, 1, ["ada@example.com"], {"email": "ada@example.com"}]}),
        json!({"permanent_bounces": "ada@example.com"}),
    ] {
        let body = success_with(&result);
        assert_eq!(
            result_of(200, &body),
            Err(DeliveryError::Temporary),
            "{body}"
        );
    }
}

#[test]
fn adp_19_a_success_for_a_different_recipient_is_a_temporary_error() {
    for list in [
        "delivered",
        "queued",
        "permanent_bounces",
        "suppressed_recipients",
    ] {
        for address in [
            "eve@example.com",
            "ada@example.org",
            "ada@example.com.evil.example",
            "Ada <ada@example.com>",
            " ada@example.com",
            "",
        ] {
            let body = success_with(&json!({list: [address]}));
            assert_eq!(
                result_of(200, &body),
                Err(DeliveryError::Temporary),
                "{body}"
            );
        }
    }
}

#[test]
fn adp_19_a_success_names_the_recipient_as_delivered_or_queued() {
    for list in ["delivered", "queued"] {
        for addresses in [
            json!(["ada@example.com"]),
            json!(["eve@example.com", "ada@example.com"]),
        ] {
            let body = success_with(&json!({list: addresses}));
            assert_eq!(result_of(200, &body), Ok(()), "{body}");
        }
    }
    // A bounce of a different address does not change the result of the recipient.
    let body = success_with(&json!({
        "delivered": ["ada@example.com"], "permanent_bounces": ["eve@example.com"],
    }));
    assert_eq!(result_of(200, &body), Ok(()));
}

#[test]
fn adp_19_the_letter_case_does_not_change_the_recipient_of_cloudflare() {
    let mut envelope = envelope();
    envelope.to = Email::new("Ada@Example.com");
    for (list, expected) in [
        ("delivered", Ok(())),
        ("queued", Ok(())),
        ("permanent_bounces", Err(DeliveryError::Permanent)),
        ("suppressed_recipients", Err(DeliveryError::Permanent)),
    ] {
        for address in ["Ada@Example.com", "Ada@example.com", "ada@example.com"] {
            let http = answering(200, &success_with(&json!({list: [address]})));
            let result = send(&http, &envelope, &text_email());
            assert_eq!(result, expected, "{list}: {address}");
        }
    }
}

#[test]
fn adp_19_a_rejection_of_the_recipient_has_priority_over_a_delivery() {
    for list in ["permanent_bounces", "suppressed_recipients"] {
        let body = success_with(&json!({
            "delivered": ["ada@example.com"], list: ["ada@example.com"],
        }));
        assert_eq!(
            result_of(200, &body),
            Err(DeliveryError::Permanent),
            "{body}"
        );
    }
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
fn adp_18_an_error_of_the_http_client_becomes_a_delivery_error_of_cloudflare() {
    for (error, expected) in [
        (HttpClientError::Timeout, DeliveryError::Temporary),
        (HttpClientError::Transport, DeliveryError::Temporary),
        (HttpClientError::ForbiddenAddress, DeliveryError::Permanent),
    ] {
        let transport = transport(FailingClient(error), sender());
        assert_eq!(
            now_or_never(transport.send(&envelope(), &text_email())).unwrap(),
            Err(expected),
            "{error:?}"
        );
    }
}

#[test]
fn adp_18_a_hostile_recipient_does_not_reach_cloudflare() {
    let http = answering(200, DELIVERED);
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
fn adp_18_a_hostile_subject_stays_on_one_line_for_cloudflare() {
    let http = answering(200, DELIVERED);
    let email = RenderedEmail {
        subject: String::from("Join A\r\nBcc: eve@example.com"),
        ..text_email()
    };
    send(&http, &envelope(), &email).unwrap();
    let body = body(&http.requests()[0]);
    assert_eq!(body["subject"], json!("Join A  Bcc: eve@example.com"));
    let fields: Vec<&String> = body.as_object().unwrap().keys().collect();
    assert_eq!(fields, ["from", "subject", "text", "to"]);
}

fn config_error(account_id: &str, token: &str) -> Option<ConnectorConfigError> {
    CloudflareTransport::new(
        Arc::new(FakeHttpClient::new()),
        account_id,
        Secret::new(token.to_owned()),
        sender(),
    )
    .err()
}

#[test]
fn adp_19_an_account_identifier_cannot_change_the_path() {
    for account_id in [
        "", "..", "a/b", "../zones", "a%2fb", "a?b", "a#b", "a b", "a\n", "\u{e9}",
    ] {
        assert_eq!(
            config_error(account_id, API_TOKEN),
            Some(ConnectorConfigError::AccountId),
            "{account_id:?}"
        );
    }
    assert_eq!(config_error(ACCOUNT, API_TOKEN), None);
}

#[test]
fn adp_19_cloudflare_refuses_an_api_token_that_a_header_cannot_have() {
    for token in ["", "token\n", "token\r\nX-Other: 1"] {
        assert_eq!(
            config_error(ACCOUNT, token),
            Some(ConnectorConfigError::ApiKey),
            "{token:?}"
        );
    }
}

#[test]
fn pol_8_the_debug_form_of_the_cloudflare_transport_has_no_api_token() {
    let text = format!("{:?}", transport(FakeHttpClient::new(), sender()));
    assert!(text.contains(ACCOUNT), "{text}");
    assert!(text.contains("[REDACTED]"), "{text}");
    assert!(!text.contains(API_TOKEN), "{text}");
}
