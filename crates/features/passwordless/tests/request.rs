//! The request of a sign-in link: `POST /v1/sign-in/email` (PWL-1, PWL-2, PWL-3, ARC-7).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;

use pqauth_core::events::{EventKind, Outcome};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::sign_in::CHALLENGE_COOKIE;
use pqauth_types::Email;
use world::{Browser, REQUEST, World, json, problem};

#[test]
fn pwl_1_a_request_gives_202_and_sends_one_sign_in_link_message() {
    let world = World::new();
    world.user(1);
    let mut browser = Browser::default();
    let response = browser.ask(&world, "User1@example.com");
    assert_eq!(response.status(), 202);
    let body = json(&response);
    assert_eq!(body["status"], "sent");
    assert!(body["challenge_id"].is_string());
    assert!(body["expires_at"].is_string());
    // PWL-2: a browser gets the binding secret only in a cookie.
    assert!(body.get("binding").is_none());
    assert!(browser.cookie(CHALLENGE_COOKIE).is_some());
    let messages = world.messages();
    let [OutboundEmail::SignInLink(message)] = messages.as_slice() else {
        panic!("{messages:?}");
    };
    assert_eq!(message.to, Email::new("User1@example.com"));
    assert!(
        message
            .link
            .starts_with("https://app.example/sign-in/email?token=pqc_"),
        "{}",
        message.link
    );
}

#[test]
fn pwl_1_the_link_and_the_code_expire_after_10_minutes() {
    let world = World::new();
    world.user(1);
    Browser::default().ask(&world, "user1@example.com");
    let message = world.last_link();
    let expected = world.now().unix_micros() + 600_000_000;
    assert_eq!(message.expires_at.unix_micros(), expected);
}

#[test]
fn pwl_2_by_default_the_message_has_no_code() {
    let world = World::new();
    world.user(1);
    Browser::default().ask(&world, "user1@example.com");
    assert_eq!(world.last_link().code, "");
}

#[test]
fn pwl_2_when_the_application_relaxes_same_device_the_message_has_a_six_digit_code() {
    let world = World::with(
        |mut config| {
            config.same_device = false;
            config
        },
        |builder| builder,
    );
    world.user(1);
    Browser::default().ask(&world, "user1@example.com");
    let code = world.last_link().code;
    assert_eq!(code.len(), 6, "{code}");
    assert!(code.bytes().all(|b| b.is_ascii_digit()), "{code}");
}

/// Each header of a response: the name and the bytes of the value.
type Headers = Vec<(String, Vec<u8>)>;

/// Gives the status, each header and the body of a response, as bytes.
fn wire(response: &http::Response<pqauth_http::Buffered>) -> (u16, Headers, Vec<u8>) {
    let headers = response
        .headers()
        .iter()
        .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
        .collect();
    (
        response.status().as_u16(),
        headers,
        response.body().bytes().to_vec(),
    )
}

#[test]
fn pwl_3_an_unknown_address_gets_no_message_and_the_same_response() {
    let known = World::new();
    known.user(1);
    let unknown = World::new();
    let first = Browser::default().ask(&known, "user1@example.com");
    let second = Browser::default().ask(&unknown, "user1@example.com");
    assert_eq!(first.status(), 202);
    // QA-7: the two responses are the same byte for byte: status, headers and body.
    assert_eq!(wire(&first), wire(&second));
    assert_eq!(known.messages().len(), 1);
    assert_eq!(unknown.messages(), []);
}

#[test]
fn pwl_3_with_allow_sign_up_an_unknown_address_gets_a_message() {
    let world = World::with(
        |mut config| {
            config.allow_sign_up = true;
            config
        },
        |builder| builder,
    );
    Browser::default().ask(&world, "new@example.com");
    assert_eq!(world.last_link().to, Email::new("new@example.com"));
}

#[test]
fn arc_13_a_closed_sign_up_mode_sends_no_message_to_an_unknown_address() {
    let world = World::with(
        |mut config| {
            config.allow_sign_up = true;
            config
        },
        |builder| builder.sign_up_mode(pqauth_core::users::SignUpMode::Closed),
    );
    let response = Browser::default().ask(&world, "new@example.com");
    assert_eq!(response.status(), 202);
    assert_eq!(world.messages(), []);
}

#[test]
fn pwl_1_a_request_with_an_address_that_is_not_valid_gives_422() {
    let world = World::new();
    let response = Browser::default().ask(&world, "not an address");
    assert_eq!(problem(&response), (422, String::from("validation_failed")));
    assert_eq!(world.messages(), []);
}

#[test]
fn arc_7_the_messages_to_one_recipient_stop_at_the_limit_with_the_same_response() {
    let world = World::new();
    world.user(1);
    let mut responses = Vec::new();
    for _ in 0..4 {
        responses.push(Browser::default().ask(&world, "user1@example.com").status());
        // The limit by client address of the send class is 3 in one minute.
        world.ports.clock.advance(Duration::from_secs(61));
    }
    assert_eq!(responses, [202, 202, 202, 202]);
    // ARC-7: the limit for each recipient is 3 messages in one hour.
    assert_eq!(world.messages().len(), 3);
}

#[test]
fn arc_7_the_request_counts_the_limit_of_the_identifier() {
    let world = World::new();
    world.user(1);
    let mut statuses = Vec::new();
    for n in 0..11 {
        let body = serde_json::json!({ "email": "user1@example.com" }).to_string();
        let mut request = Browser::default().request(REQUEST, &body);
        // A different client address for each request: only the identifier limit applies.
        request.extensions_mut().insert(pqauth_http::PeerAddress(
            format!("192.0.2.{}", 100 + n).parse().unwrap(),
        ));
        statuses.push(
            pqauth_testkit::now_or_never(world.service.handle(request))
                .unwrap()
                .status()
                .as_u16(),
        );
    }
    assert_eq!(statuses.last(), Some(&429), "{statuses:?}");
}

#[test]
fn pwl_2_a_bearer_client_gets_the_binding_in_the_body() {
    let world = World::new();
    world.user(1);
    let body = serde_json::json!({ "email": "user1@example.com", "token_transport": "body" });
    // A native client sends no Origin and no fetch metadata (API-5).
    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri(REQUEST)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(pqauth_http::Buffered::from(body.to_string().into_bytes()))
        .unwrap();
    let response = world.send(request);
    assert_eq!(response.status(), 202);
    let binding = json(&response)["binding"].as_str().unwrap().to_owned();
    assert!(binding.starts_with("pqc_"), "{binding}");
    assert!(response.headers().get(http::header::SET_COOKIE).is_none());
}

#[test]
fn crd_1_the_address_of_a_deleted_account_gets_no_message_and_the_same_response() {
    let sign_up = |config: pqauth_passwordless::PasswordlessConfig| {
        let mut config = config;
        config.allow_sign_up = true;
        config
    };
    let sink = pqauth_testkit::MemoryEventSink::new();
    let deleted = World::with(sign_up, |builder| builder.event_sink(sink.clone()));
    let user = deleted.user(1);
    deleted.ports.store.soft_delete_user(user);
    let unknown = World::with(sign_up, |builder| builder);
    let first = Browser::default().ask(&deleted, "user1@example.com");
    let second = Browser::default().ask(&unknown, "user1@example.com");
    assert_eq!(first.status(), 202);
    // QA-7: the response is the same as for an address with no account.
    assert_eq!(wire(&first), wire(&second));
    // CRD-1: the address stays reserved, and a link cannot complete. Thus no message.
    assert_eq!(deleted.messages(), []);
    // PWL-3: the server still writes the challenge.
    assert_eq!(deleted.ports.store.challenges().len(), 1);
    // CRD-1: one event tells the application, with the deleted user as the subject.
    let events: Vec<_> = sink
        .events()
        .into_iter()
        .filter(|event| event.kind == EventKind::SignUpForDeletedAccount)
        .collect();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].subject, Some(user.into()));
    assert_eq!(events[0].outcome, Outcome::Failure);
}

#[test]
fn pwl_1_the_debug_form_of_the_raw_reply_shows_no_binding() {
    use pqauth_core::feature::{Feature as _, RawInput};
    use pqauth_core::operation::Operation as _;

    let world = World::new();
    world.user(1);
    let feature = pqauth_passwordless::Passwordless::new(
        pqauth_passwordless::PasswordlessConfig::default(),
        world.ports.store.clone(),
    );
    let caller = pqauth_core::Caller {
        transport: pqauth_core::Transport::Body,
        ..pqauth_core::Caller::default()
    };
    let cx = pqauth_core::Cx::new(&world.auth, caller);
    let body = br#"{"email":"user1@example.com"}"#;
    let reply = pqauth_testkit::now_or_never(feature.call(
        &cx,
        pqauth_passwordless::email::RequestEmailSignIn::ID,
        RawInput { body },
    ))
    .unwrap()
    .unwrap();
    let output: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
    let binding = output["binding"].as_str().unwrap();
    let text = format!("{reply:?}");
    assert!(!text.contains(binding), "{text}");
    // The body in the form of a list of numbers.
    let bytes = format!("{:?}", binding.as_bytes());
    assert!(!text.contains(bytes.trim_matches(['[', ']'])), "{text}");
}

#[test]
fn pwl_1_a_request_that_the_limits_refuse_does_not_change_the_cookie() {
    let world = World::new();
    world.user(1);
    let mut browser = Browser::default();
    for _ in 0..3 {
        assert_eq!(browser.ask(&world, "user1@example.com").status(), 202);
        // The limit by client address of the send class is 3 in one minute.
        world.ports.clock.advance(Duration::from_secs(61));
    }
    let cookie = browser.cookie(CHALLENGE_COOKIE).unwrap().to_owned();
    let token = world.link_token();
    // ARC-7: the fourth message to one recipient in one hour is over the limit.
    let response = browser.ask(&world, "user1@example.com");
    assert_eq!(response.status(), 202);
    assert!(response.headers().get(http::header::SET_COOKIE).is_none());
    assert_eq!(browser.cookie(CHALLENGE_COOKIE), Some(cookie.as_str()));
    // The open link of the third request still operates in this browser.
    assert_eq!(browser.open_link(&world, &token).status(), 200);
}

#[test]
fn api_10_pwl_1_the_email_sign_in_request_declares_each_error_that_it_gives() {
    let world = World::new();
    world.user(1);
    let mut problems = vec![problem(&Browser::default().ask(&world, "not an address"))];
    // ARC-7: the requests for one identifier from different client addresses, until the
    // limit of the identifier applies.
    let limited = (0..20)
        .map(|n| {
            let body = serde_json::json!({ "email": "user1@example.com" }).to_string();
            let mut request = Browser::default().request(REQUEST, &body);
            request.extensions_mut().insert(pqauth_http::PeerAddress(
                format!("192.0.2.{}", 100 + n).parse().unwrap(),
            ));
            problem(&pqauth_testkit::now_or_never(world.service.handle(request)).unwrap())
        })
        .find(|(status, _)| *status == 429)
        .unwrap();
    problems.push(limited);
    let codes: Vec<&str> = problems.iter().map(|(_, code)| code.as_str()).collect();
    assert_eq!(codes, ["validation_failed", "rate_limited"]);
    world::assert_declared(&world, REQUEST, &problems);
}
