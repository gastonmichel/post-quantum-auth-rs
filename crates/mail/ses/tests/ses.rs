//! The requests, the signature and the errors of the SES connector (ADP-18).
//!
//! The expected signatures come from `SigV4Auth` of botocore 1.43.79, with the credentials,
//! the time and the body of these tests. The credentials are examples and are not real. The
//! `SendEmail` model of the same botocore version accepted this body and gave the same URL.
//! No step used the network.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::{Arc, Mutex};

use pqauth_core::mail::{DeliveryError, Email};
use pqauth_core::ports::{
    BoxFuture, Duration, HttpClient, HttpClientError, OutboundMethod, OutboundRequest,
    OutboundResponse, UrlSource,
};
use pqauth_mail::connector::{ConnectorConfigError, Sender};
use pqauth_mail::{EmailTransport, Envelope, RenderedEmail};
use pqauth_mail_ses::{Credentials, CredentialsError, CredentialsSource, SesTransport};
use pqauth_testkit::mail::one_message_of_each_type;
use pqauth_testkit::{FakeClock, FakeHttpClient, now_or_never};
use pqauth_types::Secret;
use serde_json::{Value, json};

const HOST: &str = "email.eu-west-1.amazonaws.com";
const URL: &str = "https://email.eu-west-1.amazonaws.com/v2/email/outbound-emails";
const SECRET_KEY: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
const SESSION_TOKEN: &str = "test-session-token";
/// The body that the expected signatures cover.
const BODY: &str = r#"{"Content":{"Simple":{"Body":{"Text":{"Charset":"UTF-8","Data":"Open https://app.example/link/1"}},"Subject":{"Charset":"UTF-8","Data":"Verify"}}},"Destination":{"ToAddresses":["ada@example.com"]},"FromEmailAddress":"Example App <auth@example.com>"}"#;

/// A source that gives each item of a list one time, and then fails. An item is the
/// optional session token.
struct ListedCredentials(Mutex<Vec<Option<&'static str>>>);

impl ListedCredentials {
    fn new(tokens: &[Option<&'static str>]) -> Arc<Self> {
        Arc::new(Self(Mutex::new(tokens.to_vec())))
    }
}

impl CredentialsSource for ListedCredentials {
    fn credentials(&self) -> BoxFuture<'_, Result<Credentials, CredentialsError>> {
        let mut tokens = self.0.lock().unwrap();
        let item = (!tokens.is_empty()).then(|| tokens.remove(0));
        Box::pin(async move {
            let token = item.ok_or(CredentialsError)?;
            let credentials =
                Credentials::new("AKIDEXAMPLE", Secret::new(String::from(SECRET_KEY)));
            Ok(match token {
                Some(token) => credentials.with_session_token(Secret::new(token.to_owned())),
                None => credentials,
            })
        })
    }
}

fn sender() -> Sender {
    Sender::new("auth@example.com")
        .and_then(|sender| sender.with_name("Example App"))
        .unwrap()
}

/// 2026-12-05T14:03:11Z.
fn clock() -> FakeClock {
    FakeClock::new(Duration::from_secs(1_796_479_391))
}

fn transport(http: impl HttpClient + 'static, credentials: Arc<ListedCredentials>) -> SesTransport {
    SesTransport::new(
        Arc::new(http),
        Arc::new(clock()),
        credentials,
        "eu-west-1",
        sender(),
    )
    .unwrap()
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

fn answer(status: u16, headers: &[(&str, &str)], body: &str) -> FakeHttpClient {
    FakeHttpClient::new().answer(
        OutboundMethod::Post,
        URL,
        OutboundResponse {
            status,
            headers: headers
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
            body: body.as_bytes().to_vec(),
        },
    )
}

fn accepting() -> FakeHttpClient {
    answer(200, &[], r#"{"MessageId":"m"}"#)
}

fn send(
    http: &FakeHttpClient,
    token: Option<&'static str>,
    envelope: &Envelope,
    email: &RenderedEmail,
) -> Result<(), DeliveryError> {
    let transport = transport(http.clone(), ListedCredentials::new(&[token]));
    now_or_never(transport.send(envelope, email)).unwrap()
}

fn result_of(http: &FakeHttpClient) -> Result<(), DeliveryError> {
    send(http, None, &envelope(), &text_email())
}

fn header(name: &str, value: &str) -> (String, String) {
    (name.to_owned(), value.to_owned())
}

#[test]
fn adp_18_ses_gets_one_signed_post_with_the_exact_headers_and_body() {
    let http = accepting();
    assert_eq!(result_of(&http), Ok(()));

    let requests = http.requests();
    let [request] = requests.as_slice() else {
        panic!("the transport sent {} requests", requests.len());
    };
    assert_eq!(request.method, OutboundMethod::Post);
    assert_eq!(request.url, URL);
    assert_eq!(core::str::from_utf8(&request.body).unwrap(), BODY);
    assert_eq!(
        request.headers,
        [
            header("host", HOST),
            header("content-type", "application/json"),
            header("x-amz-date", "20261205T140311Z"),
            header(
                "authorization",
                "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261205/eu-west-1/ses/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=46088eb7281f88e64e48d3806869c84dda4e81ffcabe7066d752f1430e53eacb"
            ),
        ]
    );
}

#[test]
fn adp_18_ses_signs_the_session_token_of_temporary_credentials() {
    let http = accepting();
    let result = send(&http, Some(SESSION_TOKEN), &envelope(), &text_email());
    assert_eq!(result, Ok(()));
    assert_eq!(
        http.requests()[0].headers,
        [
            header("host", HOST),
            header("content-type", "application/json"),
            header("x-amz-date", "20261205T140311Z"),
            header("x-amz-security-token", SESSION_TOKEN),
            header(
                "authorization",
                "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261205/eu-west-1/ses/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-security-token, Signature=60a6b14e7c8c54129db0b0450b534dd9b4f58acfa0b1e25e55478089de192c5a"
            ),
        ]
    );
}

#[test]
fn adp_18_ses_gets_the_credentials_from_the_source_for_each_email() {
    let http = accepting();
    let source = ListedCredentials::new(&[Some("token-1"), Some("token-2")]);
    let transport = transport(http.clone(), source);
    let envelope = envelope();
    let email = text_email();
    let send = || now_or_never(transport.send(&envelope, &email)).unwrap();
    assert_eq!(send(), Ok(()));
    assert_eq!(send(), Ok(()));
    // The source fails at the third call. The connector sends no request.
    assert_eq!(send(), Err(DeliveryError::Temporary));
    let tokens: Vec<String> = http
        .requests()
        .iter()
        .flat_map(|request| request.headers.clone())
        .filter(|(name, _)| name == "x-amz-security-token")
        .map(|(_, value)| value)
        .collect();
    assert_eq!(tokens, ["token-1", "token-2"]);
    assert_eq!(http.requests().len(), 2);
}

#[test]
fn adp_18_the_time_of_an_ses_signature_comes_from_the_clock_port() {
    let http = accepting();
    let clock = clock();
    let transport = SesTransport::new(
        Arc::new(http.clone()),
        Arc::new(clock.clone()),
        ListedCredentials::new(&[None, None]),
        "eu-west-1",
        sender(),
    )
    .unwrap();
    for _ in 0..2 {
        now_or_never(transport.send(&envelope(), &text_email()))
            .unwrap()
            .unwrap();
        clock.advance(Duration::from_secs(60));
    }
    let dates: Vec<String> = http
        .requests()
        .iter()
        .map(|request| request.headers[2].1.clone())
        .collect();
    assert_eq!(dates, ["20261205T140311Z", "20261205T140411Z"]);
}

#[test]
fn adp_18_a_credential_with_a_line_break_does_not_reach_ses() {
    let http = accepting();
    assert_eq!(
        send(
            &http,
            Some("token\r\nX-Other: 1"),
            &envelope(),
            &text_email()
        ),
        Err(DeliveryError::Permanent)
    );
    assert_eq!(http.requests(), []);
}

#[test]
fn adp_18_ses_gets_the_html_only_if_the_email_has_it() {
    let http = accepting();
    let email = RenderedEmail {
        html: Some(String::from("<p>Caf\u{e9}</p>")),
        ..text_email()
    };
    send(&http, None, &envelope(), &email).unwrap();
    let body: Value = serde_json::from_slice(&http.requests()[0].body).unwrap();
    assert_eq!(
        body["Content"]["Simple"]["Body"],
        json!({
            "Text": {"Charset": "UTF-8", "Data": "Open https://app.example/link/1"},
            "Html": {"Charset": "UTF-8", "Data": "<p>Caf\u{e9}</p>"},
        })
    );
}

#[test]
fn adp_7_the_public_endpoint_of_ses_gets_the_address_check() {
    let http = accepting();
    result_of(&http).unwrap();
    assert_eq!(http.requests()[0].url_source, UrlSource::Outside);
}

#[test]
fn adp_18_the_status_of_ses_tells_if_a_retry_can_help() {
    for (status, expected) in [
        (200, Ok(())),
        (400, Err(DeliveryError::Permanent)),
        (403, Err(DeliveryError::Permanent)),
        (404, Err(DeliveryError::Permanent)),
        (408, Err(DeliveryError::Temporary)),
        (413, Err(DeliveryError::Permanent)),
        (429, Err(DeliveryError::Temporary)),
        (500, Err(DeliveryError::Temporary)),
        (503, Err(DeliveryError::Temporary)),
    ] {
        assert_eq!(result_of(&answer(status, &[], "")), expected, "{status}");
    }
}

#[test]
fn adp_18_a_throttling_error_of_ses_with_the_status_400_is_temporary() {
    const NAMESPACE: &str = "com.amazonaws.sesv2#ThrottlingException:http://internal.example/";
    for http in [
        answer(400, &[("x-amzn-errortype", "ThrottlingException")], ""),
        answer(400, &[("X-Amzn-ErrorType", NAMESPACE)], "{}"),
        answer(400, &[], r#"{"__type":"ThrottlingException"}"#),
        answer(
            400,
            &[],
            r#"{"__type":"com.amazonaws.sesv2#ThrottlingException"}"#,
        ),
        answer(400, &[], r#"{"code":"ThrottlingException"}"#),
    ] {
        assert_eq!(result_of(&http), Err(DeliveryError::Temporary));
    }
    for http in [
        answer(400, &[("x-amzn-errortype", "MessageRejected")], ""),
        answer(
            400,
            &[],
            r#"{"__type":"MailFromDomainNotVerifiedException"}"#,
        ),
        answer(400, &[], r#"{"message":"ThrottlingException"}"#),
        // The header has priority over the body.
        answer(
            400,
            &[("x-amzn-errortype", "MessageRejected")],
            r#"{"__type":"ThrottlingException"}"#,
        ),
    ] {
        assert_eq!(result_of(&http), Err(DeliveryError::Permanent));
    }
}

#[test]
fn adp_18_an_expired_session_token_of_ses_is_temporary() {
    const NAMESPACE: &str = "com.amazonaws.sesv2#ExpiredTokenException:http://internal.example/";
    for http in [
        answer(403, &[("x-amzn-errortype", "ExpiredTokenException")], ""),
        answer(403, &[("X-Amzn-ErrorType", "ExpiredToken")], "{}"),
        answer(403, &[("x-amzn-errortype", NAMESPACE)], "{}"),
        answer(403, &[], r#"{"__type":"ExpiredTokenException"}"#),
        answer(403, &[], r#"{"__type":"ExpiredToken"}"#),
        answer(403, &[], r#"{"code":"ExpiredTokenException"}"#),
        answer(400, &[], r#"{"__type":"ExpiredTokenException"}"#),
    ] {
        assert_eq!(result_of(&http), Err(DeliveryError::Temporary), "{http:?}");
    }
}

#[test]
fn adp_18_an_other_403_error_of_ses_is_permanent() {
    for name in [
        "AccessDeniedException",
        "InvalidClientTokenId",
        "InvalidSignatureException",
        "NotAuthorized",
        "UnrecognizedClientException",
    ] {
        for http in [
            answer(403, &[("x-amzn-errortype", name)], ""),
            answer(403, &[], &json!({"__type": name}).to_string()),
            // The message is text for a person. It is not the name of the error.
            answer(
                403,
                &[],
                &json!({"__type": name, "message": "ExpiredTokenException"}).to_string(),
            ),
        ] {
            assert_eq!(result_of(&http), Err(DeliveryError::Permanent), "{name}");
        }
    }
}

#[test]
fn adp_18_a_retry_after_an_expired_token_gets_new_credentials_for_ses() {
    let http = answer(403, &[("x-amzn-errortype", "ExpiredTokenException")], "");
    let source = ListedCredentials::new(&[Some("token-1"), Some("token-2")]);
    let transport = transport(http.clone(), source);
    for token in ["token-1", "token-2"] {
        let error = now_or_never(transport.send(&envelope(), &text_email()))
            .unwrap()
            .unwrap_err();
        assert!(error.can_retry());
        let request = http.requests().pop().unwrap();
        assert!(
            request
                .headers
                .contains(&header("x-amz-security-token", token))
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
fn adp_18_an_error_of_the_http_client_becomes_a_delivery_error_of_ses() {
    for (error, expected) in [
        (HttpClientError::Timeout, DeliveryError::Temporary),
        (HttpClientError::Transport, DeliveryError::Temporary),
        (HttpClientError::ForbiddenAddress, DeliveryError::Permanent),
    ] {
        let transport = transport(FailingClient(error), ListedCredentials::new(&[None]));
        assert_eq!(
            now_or_never(transport.send(&envelope(), &text_email())).unwrap(),
            Err(expected),
            "{error:?}"
        );
    }
}

#[test]
fn adp_18_a_hostile_recipient_does_not_reach_ses() {
    let http = accepting();
    for address in [
        "eve,ada@example.com",
        "Ada <ada@example.com>",
        "ada@example.com\r\nBcc: eve@example.com",
    ] {
        let mut envelope = envelope();
        envelope.to = Email::new(address);
        assert_eq!(
            send(&http, None, &envelope, &text_email()),
            Err(DeliveryError::Permanent),
            "{address:?}"
        );
    }
    assert_eq!(http.requests(), []);
}

#[test]
fn adp_18_a_hostile_subject_stays_on_one_line_for_ses() {
    let http = accepting();
    let email = RenderedEmail {
        subject: String::from("Join A\r\nBcc: eve@example.com"),
        ..text_email()
    };
    send(&http, None, &envelope(), &email).unwrap();
    let body: Value = serde_json::from_slice(&http.requests()[0].body).unwrap();
    assert_eq!(
        body["Content"]["Simple"]["Subject"]["Data"],
        json!("Join A  Bcc: eve@example.com")
    );
    assert_eq!(
        body["Destination"],
        json!({"ToAddresses": ["ada@example.com"]})
    );
}

fn config_error(region: &str, sender: Sender) -> Option<ConnectorConfigError> {
    SesTransport::new(
        Arc::new(FakeHttpClient::new()),
        Arc::new(clock()),
        ListedCredentials::new(&[]),
        region,
        sender,
    )
    .err()
}

#[test]
fn adp_18_a_region_cannot_change_the_host() {
    for region in [
        "",
        "eu-west-1.evil.example/",
        "evil.example#",
        "eu-west-1@evil",
        "a/b",
        "a:1",
        "EU-WEST-1",
        "eu west",
        "eu-west-1\n",
        "\u{e9}",
    ] {
        assert_eq!(
            config_error(region, sender()),
            Some(ConnectorConfigError::Region),
            "{region:?}"
        );
    }
    assert_eq!(config_error("us-gov-west-1", sender()), None);
}

#[test]
fn adp_18_a_region_of_ses_is_one_dns_label() {
    let longest = "a".repeat(63);
    let too_long = "a".repeat(64);
    for region in ["-", "-eu-west-1", "eu-west-1-", too_long.as_str()] {
        assert_eq!(
            config_error(region, sender()),
            Some(ConnectorConfigError::Region),
            "{region:?}"
        );
    }
    for region in ["a", "eu-west-1", longest.as_str()] {
        assert_eq!(config_error(region, sender()), None, "{region:?}");
    }
}

#[test]
fn adp_18_ses_refuses_a_region_with_an_endpoint_in_a_different_domain() {
    for region in [
        "cn-north-1",
        "cn-northwest-1",
        "us-iso-east-1",
        "us-isob-east-1",
        "eu-isoe-west-1",
        "us-isof-south-1",
        "eusc-de-east-1",
    ] {
        assert_eq!(
            config_error(region, sender()),
            Some(ConnectorConfigError::Region),
            "{region:?}"
        );
    }
}

#[test]
fn adp_18_ses_sends_to_the_endpoint_of_a_govcloud_region() {
    let url = "https://email.us-gov-west-1.amazonaws.com/v2/email/outbound-emails";
    let http = FakeHttpClient::new().answer(
        OutboundMethod::Post,
        url,
        OutboundResponse {
            status: 200,
            headers: Vec::new(),
            body: Vec::new(),
        },
    );
    let transport = SesTransport::new(
        Arc::new(http.clone()),
        Arc::new(clock()),
        ListedCredentials::new(&[None]),
        "us-gov-west-1",
        sender(),
    )
    .unwrap();
    let result = now_or_never(transport.send(&envelope(), &text_email())).unwrap();
    assert_eq!(result, Ok(()));
    assert_eq!(http.requests()[0].url, url);
}

#[test]
fn adp_18_ses_refuses_a_sender_name_that_is_not_ascii() {
    let named = |name| {
        Sender::new("auth@example.com")
            .and_then(|sender| sender.with_name(name))
            .unwrap()
    };
    assert_eq!(
        config_error("eu-west-1", named("Caf\u{e9}")),
        Some(ConnectorConfigError::SenderName)
    );
    let encoded = named("=?UTF-8?Q?Caf=C3=A9?=");
    assert_eq!(
        encoded.mailbox(),
        "=?UTF-8?Q?Caf=C3=A9?= <auth@example.com>"
    );
    assert_eq!(config_error("eu-west-1", encoded), None);
}

#[test]
fn pol_8_the_debug_forms_of_the_ses_connector_have_no_secret() {
    let source = ListedCredentials::new(&[Some(SESSION_TOKEN)]);
    let credentials = now_or_never(source.credentials()).unwrap().unwrap();
    let transport = transport(FakeHttpClient::new(), source);
    let text = format!("{transport:?} {credentials:?} {CredentialsError:?} {CredentialsError}");
    assert!(text.contains("eu-west-1"), "{text}");
    assert!(text.contains("[REDACTED]"), "{text}");
    assert!(!text.contains(SECRET_KEY), "{text}");
    assert!(!text.contains(SESSION_TOKEN), "{text}");
}
