//! A sign-in with a second factor through the facade (TFA-1, PWL-1, ARC-4).
//!
//! The test uses the features only through `pqauth`, and it uses the fake ports.
#![cfg(all(feature = "passwordless", feature = "two-factor"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::sync::Arc;

use http::header::{CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE};
use http::{Method, Request};
use pqauth::mail::OutboundEmail;
use pqauth::passwordless::PasswordlessConfig;
use pqauth::ports::{Clock as _, Duration};
use pqauth::prelude::*;
use pqauth::two_factor::{TwoFactorConfig, base32, totp};
use pqauth_http::{AuthService, Buffered, ClientAddressSource, PeerAddress};
use pqauth_testkit::{MemoryKeyValue, TestPorts, fixtures, now_or_never};
use serde_json::{Value, json};

/// The name of the session cookie (SES-3).
const SESSION_COOKIE: &str = "__Host-pqauth.session";

/// An application with the passwordless feature and the two-factor feature.
struct Application {
    ports: TestPorts,
    service: AuthService,
}

impl Application {
    fn new() -> Self {
        let ports = TestPorts::new();
        let mut config = PasswordlessConfig::default();
        // PWL-3: the first sign-in creates the user.
        config.allow_sign_up = true;
        let auth = pqauth::Auth::builder()
            .base_url(fixtures::BASE_URL)
            .unwrap()
            .store(ports.store.clone())
            .keyring(fixtures::keyring())
            .runtime(ports.runtime())
            .entropy(ports.entropy())
            .mailer(ports.outbox.clone())
            .key_value(MemoryKeyValue::new(Arc::new(ports.clock.clone())))
            .passwordless(config)
            .two_factor(TwoFactorConfig::default())
            .build()
            .unwrap();
        let service = AuthService::builder(auth)
            .client_address(ClientAddressSource::Socket)
            .build()
            .unwrap();
        Self { ports, service }
    }

    /// Gives the TOTP code of `secret` (base32) at the time of the fake clock.
    fn code(&self, secret: &str) -> String {
        let key = base32::decode(secret).unwrap();
        let step = totp::step_at(self.ports.clock.now().as_secs());
        totp::code(&key, step, totp::DIGITS)
            .unwrap()
            .expose_secret()
            .clone()
    }

    /// Runs the spawned tasks, and gives the token of the last sign-in link.
    fn link_token(&self) -> String {
        while self.ports.spawner.run_until_idle() > 0 {}
        let messages = self.ports.outbox.messages();
        let Some(OutboundEmail::SignInLink(message)) = messages.last() else {
            panic!("the last message is not a SignInLink message: {messages:?}");
        };
        message.link.split_once("token=").unwrap().1.to_owned()
    }
}

/// A browser that keeps the cookies.
#[derive(Default)]
struct Browser(BTreeMap<String, String>);

impl Browser {
    /// Sends a POST request with a JSON body, and gives the status and the body of the
    /// response.
    fn post(&mut self, application: &Application, path: &str, body: &Value) -> (u16, Value) {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(CONTENT_TYPE, "application/json")
            .header(ORIGIN, fixtures::BASE_URL)
            .header("sec-fetch-site", "same-origin");
        if !self.0.is_empty() {
            let cookies: Vec<String> = self.0.iter().map(|(n, v)| format!("{n}={v}")).collect();
            request = request.header(COOKIE, cookies.join("; "));
        }
        let mut request = request
            .body(Buffered::from(body.to_string().into_bytes()))
            .unwrap();
        request
            .extensions_mut()
            .insert(PeerAddress("192.0.2.10".parse().unwrap()));
        let response = now_or_never(application.service.handle(request)).unwrap();
        for header in response.headers().get_all(SET_COOKIE) {
            let text = header.to_str().unwrap();
            let (name, value) = text.split(';').next().unwrap().split_once('=').unwrap();
            if text.contains("Max-Age=0") {
                self.0.remove(name);
            } else {
                self.0.insert(name.to_owned(), value.to_owned());
            }
        }
        let body = serde_json::from_slice(response.body().bytes()).unwrap();
        (response.status().as_u16(), body)
    }

    /// Signs in with an email link, and gives the body of the completion.
    fn open_link(&mut self, application: &Application) -> Value {
        let body = json!({ "email": "ada@example.com" });
        let (status, reply) = self.post(application, "/v1/sign-in/email", &body);
        assert_eq!(status, 202, "{reply}");
        let body = json!({ "token": application.link_token() });
        let (status, reply) = self.post(application, "/v1/sign-in/email/complete", &body);
        assert_eq!(status, 200, "{reply}");
        reply
    }
}

#[test]
fn tfa_1_arc_4_a_sign_in_through_the_facade_asks_for_the_second_factor() {
    let application = Application::new();
    // The user signs up with an email link, and enrolls TOTP.
    let mut browser = Browser::default();
    assert_eq!(browser.open_link(&application)["status"], "complete");
    let (status, reply) = browser.post(&application, "/v1/two-factor/totp/enroll", &json!({}));
    assert_eq!(status, 200, "{reply}");
    let secret = reply["secret"].as_str().unwrap().to_owned();
    let body = json!({ "code": application.code(&secret) });
    let (status, reply) = browser.post(&application, "/v1/two-factor/totp/confirm", &body);
    assert_eq!(status, 200, "{reply}");
    application.ports.clock.advance(Duration::from_mins(2));

    // The next sign-in gives a challenge and no session.
    let mut browser = Browser::default();
    let reply = browser.open_link(&application);
    assert_eq!(reply["status"], "challenge_required", "{reply}");
    assert!(!browser.0.contains_key(SESSION_COOKIE));

    // The TOTP code completes the sign-in.
    let path = format!(
        "/v1/challenges/{}/verify",
        reply["challenge"]["id"].as_str().unwrap()
    );
    let body = json!({ "method": "totp", "code": application.code(&secret) });
    let (status, reply) = browser.post(&application, &path, &body);
    assert_eq!(status, 200, "{reply}");
    assert_eq!(reply["status"], "complete");
    assert_eq!(reply["session"]["assurance"], 2);
    assert!(browser.0.contains_key(SESSION_COOKIE));
}
