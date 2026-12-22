//! `POST /v1/sign-in/email/complete`: a wrong answer to an open challenge records
//! `challenge_failed`. A request that is not an answer to an open challenge records no
//! event (PLT-2, QA-7).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::sync::atomic::Ordering;

use pqauth_core::Auth;
use pqauth_core::events::{AuditEvent, EventKind, Outcome};
use pqauth_core::limits::{Limit, RateLimits};
use pqauth_core::session::AuthMethod;
use pqauth_http::{AuthService, ClientAddressSource};
use pqauth_passwordless::{Passwordless, PasswordlessConfig};
use pqauth_testkit::{MemoryEventSink, MemoryKeyValue, TestPorts, fixtures};
use pqauth_types::{ChallengeId, UserId};
use world::held::{Gate, Held};
use world::{Browser, World, json, problem};

/// A world with an event sink. `same_device` is `false`, thus the code is available.
fn listening(allow_sign_up: bool) -> (World, MemoryEventSink) {
    let sink = MemoryEventSink::new();
    let events = sink.clone();
    let world = World::with(
        |mut config| {
            config.same_device = false;
            config.allow_sign_up = allow_sign_up;
            config
        },
        |builder| builder.event_sink(events),
    );
    (world, sink)
}

/// A world with an event sink, whose kernel store has the controls of `gate`.
fn held(gate: &Gate) -> (World, MemoryEventSink) {
    let ports = TestPorts::new();
    let sink = MemoryEventSink::new();
    let mut config = PasswordlessConfig::default();
    config.same_device = false;
    let feature = Passwordless::new(config, ports.store.clone());
    let minute = core::time::Duration::from_mins(1);
    let auth = Auth::builder_unchecked()
        .base_url(fixtures::BASE_URL)
        .unwrap()
        .store(Held {
            inner: ports.store.clone(),
            gate: gate.clone(),
        })
        .keyring(fixtures::keyring())
        .runtime(ports.runtime())
        .entropy(ports.entropy())
        .mailer(ports.outbox.clone())
        .key_value(MemoryKeyValue::new(std::sync::Arc::new(
            ports.clock.clone(),
        )))
        .rate_limits(RateLimits {
            identifier: Limit::new(1000, minute),
            recipient: Limit::new(1000, minute),
            ..RateLimits::default()
        })
        .event_sink(sink.clone())
        .feature(feature)
        .build()
        .unwrap();
    let service = AuthService::builder(auth.clone())
        .client_address(ClientAddressSource::Socket)
        .build()
        .unwrap();
    let world = World {
        ports,
        auth,
        service,
    };
    (world, sink)
}

/// Asks for a sign-in for `email` in `browser`, and gives the challenge identifier.
fn ask(world: &World, browser: &mut Browser, email: &str) -> String {
    let response = browser.ask(world, email);
    assert_eq!(response.status(), 202);
    json(&response)["challenge_id"].as_str().unwrap().to_owned()
}

/// Gives the `challenge_failed` events of `sink`.
fn failed(sink: &MemoryEventSink) -> Vec<AuditEvent> {
    sink.events()
        .into_iter()
        .filter(|event| matches!(event.kind, EventKind::ChallengeFailed(_)))
        .collect()
}

/// Makes sure that `events` is one `challenge_failed` event for `challenge`, with
/// `method` and `subject`.
fn assert_one(events: &[AuditEvent], challenge: &str, method: AuthMethod, subject: Option<UserId>) {
    let challenge: ChallengeId = challenge.parse().unwrap();
    assert_eq!(events.len(), 1, "{events:?}");
    let event = &events[0];
    assert_eq!(event.kind, EventKind::ChallengeFailed(challenge));
    assert_eq!(event.outcome, Outcome::Failure);
    assert_eq!(event.method, Some(method));
    assert_eq!(event.subject, subject.map(Into::into));
}

/// Gives the body of `response` with no `request_id`, which is different for each request.
fn body(response: &http::Response<pqauth_http::Buffered>) -> serde_json::Value {
    let mut body = json(response);
    body.as_object_mut().unwrap().remove("request_id");
    body
}

/// Gives a six-digit code that is not `code`.
fn wrong(code: &str) -> String {
    let digit = (code.as_bytes()[0] - b'0' + 1) % 10;
    format!("{digit}{}", &code[1..])
}

#[test]
fn plt_2_a_wrong_email_code_records_challenge_failed() {
    let (world, sink) = listening(false);
    let user = world.user(1);
    let mut browser = Browser::default();
    let challenge = ask(&world, &mut browser, "user1@example.com");
    let code = world.last_link().code;
    let response = browser.type_code(&world, &challenge, &wrong(&code));
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
    assert_one(
        &failed(&sink),
        &challenge,
        AuthMethod::EmailCode,
        Some(user),
    );
}

#[test]
fn plt_2_a_wrong_email_code_for_an_address_with_no_account_records_challenge_failed_with_no_subject()
 {
    let (world, sink) = listening(false);
    let mut browser = Browser::default();
    let challenge = ask(&world, &mut browser, "nobody@example.com");
    let response = browser.type_code(&world, &challenge, "123456");
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
    assert_one(&failed(&sink), &challenge, AuthMethod::EmailCode, None);
}

#[test]
fn plt_2_a_wrong_email_code_records_challenge_failed_also_when_the_count_fails() {
    let gate = Gate::default();
    let (world, sink) = held(&gate);
    let user = world.user(1);
    let mut browser = Browser::default();
    let challenge = ask(&world, &mut browser, "user1@example.com");
    let code = world.last_link().code;
    gate.broken.store(true, Ordering::SeqCst);
    let response = browser.type_code(&world, &challenge, &wrong(&code));
    // The error of the count is the reply.
    assert_eq!(response.status(), 500);
    assert_eq!(gate.failures.load(Ordering::SeqCst), 1);
    assert_one(
        &failed(&sink),
        &challenge,
        AuthMethod::EmailCode,
        Some(user),
    );
}

#[test]
fn plt_2_a_correct_link_in_the_wrong_browser_records_challenge_failed() {
    let (world, sink) = listening(false);
    let user = world.user(1);
    let mut asked = Browser::default();
    let challenge = ask(&world, &mut asked, "user1@example.com");
    let mut other = Browser::default();
    let response = other.open_link(&world, &world.link_token());
    assert_eq!(problem(&response), (403, String::from("wrong_browser")));
    assert_one(
        &failed(&sink),
        &challenge,
        AuthMethod::EmailLink,
        Some(user),
    );
}

#[test]
fn plt_2_a_correct_link_in_the_wrong_browser_for_an_address_with_no_account_records_challenge_failed_with_no_subject()
 {
    let (world, sink) = listening(true);
    let mut asked = Browser::default();
    let challenge = ask(&world, &mut asked, "nobody@example.com");
    let mut other = Browser::default();
    let response = other.open_link(&world, &world.link_token());
    assert_eq!(problem(&response), (403, String::from("wrong_browser")));
    assert_one(&failed(&sink), &challenge, AuthMethod::EmailLink, None);
}

#[test]
fn plt_2_an_unknown_link_token_records_no_event() {
    let (world, sink) = listening(false);
    world.user(1);
    let mut browser = Browser::default();
    ask(&world, &mut browser, "user1@example.com");
    let unknown = "pqc_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB";
    for token in [unknown, "not a token"] {
        let response = browser.open_link(&world, token);
        assert_eq!(problem(&response), (401, String::from("invalid_token")));
    }
    assert_eq!(failed(&sink), []);
}

#[test]
fn plt_2_a_code_for_an_unknown_challenge_records_no_event() {
    let (world, sink) = listening(false);
    world.user(1);
    let mut browser = Browser::default();
    ask(&world, &mut browser, "user1@example.com");
    let unknown = ChallengeId::new(world.now(), [99; 10]).unwrap().to_string();
    let response = browser.type_code(&world, &unknown, "123456");
    assert_eq!(problem(&response), (404, String::from("not_found")));
    assert_eq!(failed(&sink), []);
}

#[test]
fn plt_2_api_7_a_code_from_a_browser_with_no_binding_or_a_different_binding_records_no_event() {
    let (world, sink) = listening(false);
    world.user(1);
    world.user(2);
    let mut asked = Browser::default();
    let challenge = ask(&world, &mut asked, "user1@example.com");
    let code = world.last_link().code;
    let mut other = Browser::default();
    ask(&world, &mut other, "user2@example.com");
    for browser in [&mut Browser::default(), &mut other] {
        let response = browser.type_code(&world, &challenge, &wrong(&code));
        assert_eq!(problem(&response), (404, String::from("not_found")));
    }
    assert_eq!(failed(&sink), []);
}

#[test]
fn plt_2_an_answer_to_an_expired_challenge_records_no_event() {
    let (world, sink) = listening(false);
    world.user(1);
    let mut browser = Browser::default();
    let challenge = ask(&world, &mut browser, "user1@example.com");
    let message = world.last_link();
    let token = world.link_token();
    world
        .ports
        .clock
        .advance(core::time::Duration::from_mins(10));
    let response = browser.type_code(&world, &challenge, &wrong(&message.code));
    assert_eq!(problem(&response), (410, String::from("challenge_expired")));
    let response = Browser::default().open_link(&world, &token);
    assert_eq!(problem(&response), (410, String::from("challenge_expired")));
    assert_eq!(failed(&sink), []);
}

#[test]
fn plt_2_an_answer_to_a_used_challenge_records_no_event() {
    let (world, sink) = listening(false);
    world.user(1);
    let mut browser = Browser::default();
    let challenge = ask(&world, &mut browser, "user1@example.com");
    let message = world.last_link();
    let token = world.link_token();
    let binding = browser
        .cookie(pqauth_core::sign_in::CHALLENGE_COOKIE)
        .unwrap()
        .to_owned();
    assert_eq!(
        browser
            .type_code(&world, &challenge, &message.code)
            .status(),
        200
    );
    browser.cookies.insert(
        String::from(pqauth_core::sign_in::CHALLENGE_COOKIE),
        binding,
    );
    let response = browser.type_code(&world, &challenge, &wrong(&message.code));
    assert_eq!(
        problem(&response),
        (410, String::from("challenge_consumed"))
    );
    let response = Browser::default().open_link(&world, &token);
    assert_eq!(
        problem(&response),
        (410, String::from("challenge_consumed"))
    );
    assert_eq!(failed(&sink), []);
}

#[test]
fn plt_2_qa_7_a_wrong_answer_gives_the_same_reply_and_calls_with_and_without_an_account() {
    let gate = Gate::default();
    let (world, sink) = held(&gate);
    world.user(1);
    let mut replies = Vec::new();
    for email in ["user1@example.com", "nobody@example.com"] {
        let mut browser = Browser::default();
        let challenge = ask(&world, &mut browser, email);
        let before = gate.failures.load(Ordering::SeqCst);
        let response = browser.type_code(&world, &challenge, "000000");
        let counted = gate.failures.load(Ordering::SeqCst) - before;
        replies.push((response.status(), body(&response), counted));
    }
    assert_eq!(replies[0], replies[1]);
    assert_eq!(replies[0].2, 1);
    let methods: Vec<_> = failed(&sink).iter().map(|event| event.method).collect();
    assert_eq!(methods, [Some(AuthMethod::EmailCode); 2]);
}

#[test]
fn plt_2_qa_7_a_link_in_the_wrong_browser_gives_the_same_reply_with_and_without_an_account() {
    let (world, sink) = listening(true);
    let user = world.user(1);
    let mut replies = Vec::new();
    let mut challenges = Vec::new();
    for email in ["user1@example.com", "nobody@example.com"] {
        challenges.push(ask(&world, &mut Browser::default(), email));
        let response = Browser::default().open_link(&world, &world.link_token());
        replies.push((response.status(), body(&response)));
    }
    assert_eq!(replies[0], replies[1]);
    let events = failed(&sink);
    assert_eq!(events.len(), 2, "{events:?}");
    assert_one(
        &events[..1],
        &challenges[0],
        AuthMethod::EmailLink,
        Some(user),
    );
    assert_one(&events[1..], &challenges[1], AuthMethod::EmailLink, None);
}

#[test]
fn plt_2_the_challenge_failed_event_has_no_address_no_code_and_no_token() {
    let (world, sink) = listening(true);
    world.user(1);
    for email in ["user1@example.com", "nobody@example.com"] {
        let mut browser = Browser::default();
        let challenge = ask(&world, &mut browser, email);
        let message = world.last_link();
        let token = world.link_token();
        let typed = wrong(&message.code);
        browser.type_code(&world, &challenge, &typed);
        Browser::default().open_link(&world, &token);
        let text = serde_json::to_string(&sink.events()).unwrap();
        for secret in [email, &message.code, &typed, &token] {
            assert!(!text.contains(secret), "an event contains {secret}");
        }
    }
    assert_eq!(failed(&sink).len(), 4);
}
