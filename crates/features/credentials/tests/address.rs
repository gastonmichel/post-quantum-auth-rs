//! The addresses that the routes of the feature accept (CRD-1).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;

use http::Response;
use pqauth_core::mail::OutboundEmail;
use pqauth_core::user::User;
use pqauth_http::{Buffered, PeerAddress};
use pqauth_testkit::{fixtures, now_or_never};
use pqauth_types::Email;
use world::{Browser, World, json, problem};

const SIGN_UP: &str = "/v1/sign-up/password";
const VERIFY: &str = "/v1/email/verify";
const SIGN_IN: &str = "/v1/sign-in/password";
const RESET: &str = "/v1/password/reset-request";
const CHANGE: &str = "/v1/email/change";
const GOOD: &str = "correct horse battery staple";

/// One address with an international domain, and the form that pqauth stores.
const UNICODE: &str = "ada@b\u{fc}cher.example";
const ASCII: &str = "ada@xn--bcher-kva.example";

/// Addresses that CRD-1 does not permit.
const REFUSED: [&str; 8] = [
    "eve,ada@example.com",
    "\"ada\"@example.com",
    "b\u{fc}cher@example.com",
    "ada @example.com",
    "ada@example.com.",
    "ada@ex%61mple.com",
    "ada@1.2.3.4",
    "ada@[127.0.0.1]",
];

fn email(address: &str) -> String {
    serde_json::json!({ "email": address }).to_string()
}

fn sign_in_body(address: &str, password: &str) -> String {
    serde_json::json!({"email": address, "password": password}).to_string()
}

/// Signs up `address`, and sets the password [`GOOD`] with the link of the message.
fn sign_up(world: &World, address: &str) -> Browser {
    let mut browser = Browser::default();
    let response = browser.post(world, SIGN_UP, &email(address));
    assert_eq!(response.status(), 202, "{}", world::text(&response));
    let body = serde_json::json!({"token": world.verify_token(), "password": GOOD});
    let response = browser.post(world, VERIFY, &body.to_string());
    assert_eq!(response.status(), 200, "{}", world::text(&response));
    browser
}

/// Each header of a response: the name and the bytes of the value.
type Headers = Vec<(String, Vec<u8>)>;

/// The status, each header and the body of a response.
fn wire(response: &Response<Buffered>) -> (u16, Headers, Vec<u8>) {
    let headers = response
        .headers()
        .iter()
        .map(|(name, value)| (name.to_string(), value.as_bytes().to_vec()))
        .collect();
    (
        response.status().as_u16(),
        headers,
        response.body().bytes().to_vec(),
    )
}

#[test]
fn crd_1_a_sign_up_with_an_international_domain_sends_to_and_stores_the_ascii_form() {
    let world = World::new();
    let mut browser = sign_up(&world, UNICODE);
    let messages = world.messages();
    let [OutboundEmail::VerifyEmail(message)] = messages.as_slice() else {
        panic!("{messages:?}");
    };
    assert_eq!(message.to, Email::new(ASCII));
    let response = browser.post(&world, SIGN_IN, &sign_in_body(ASCII, GOOD));
    assert_eq!(response.status(), 200, "{}", world::text(&response));
    assert_eq!(json(&response)["user"]["email"], ASCII);
}

#[test]
fn crd_1_white_space_at_the_ends_of_an_address_is_removed_at_sign_up_and_at_sign_in() {
    let world = World::new();
    let mut browser = sign_up(&world, " ada@example.com ");
    let messages = world.messages();
    let [OutboundEmail::VerifyEmail(message)] = messages.as_slice() else {
        panic!("{messages:?}");
    };
    assert_eq!(message.to, Email::new("ada@example.com"));
    let body = sign_in_body("\tada@example.com\r\n", GOOD);
    let response = browser.post(&world, SIGN_IN, &body);
    assert_eq!(response.status(), 200, "{}", world::text(&response));
    assert_eq!(json(&response)["user"]["email"], "ada@example.com");
}

#[test]
fn crd_1_the_two_forms_of_an_international_domain_reach_the_same_account() {
    let world = World::new();
    let mut browser = sign_up(&world, UNICODE);
    let mut users = Vec::new();
    for address in [UNICODE, ASCII, "ADA@B\u{dc}CHER.example"] {
        let response = browser.post(&world, SIGN_IN, &sign_in_body(address, GOOD));
        let output = json(&response);
        assert_eq!(output["status"], "complete", "{address}");
        users.push(output["user"]["id"].clone());
        let before = world.messages().len();
        let response = Browser::default().post(&world, RESET, &email(address));
        assert_eq!(response.status(), 202);
        let messages = world.messages();
        assert_eq!(messages.len(), before + 1, "{address}: {messages:?}");
        let Some(OutboundEmail::PasswordReset(message)) = messages.last() else {
            panic!("{address}: {messages:?}");
        };
        assert_eq!(message.to, Email::new(ASCII), "{address}");
        // ARC-7: one recipient gets 3 messages in each hour at most.
        world.ports.clock.advance(Duration::from_hours(1));
    }
    assert!(users.iter().all(|user| *user == users[0]), "{users:?}");
    assert!(users[0].is_string());
    // A second sign-up with the other form finds the account.
    Browser::default().post(&world, SIGN_UP, &email(ASCII));
    let messages = world.messages();
    let Some(OutboundEmail::AccountExists(message)) = messages.last() else {
        panic!("{messages:?}");
    };
    assert_eq!(message.to, Email::new(ASCII));
}

#[test]
fn crd_1_an_email_change_sends_to_and_stores_the_ascii_form() {
    let world = World::new();
    let user = world.password_user(1, GOOD);
    let mut browser = world.session_browser(user, 1);
    let response = browser.post(&world, CHANGE, &email(UNICODE));
    assert_eq!(response.status(), 202, "{}", world::text(&response));
    let messages = world.messages();
    let [
        OutboundEmail::EmailChangeVerify(verify),
        OutboundEmail::EmailChangeApprove(approve),
    ] = messages.as_slice()
    else {
        panic!("{messages:?}");
    };
    assert_eq!(verify.to, Email::new(ASCII));
    assert_eq!(approve.new_address, Email::new(ASCII));
    let mut answer = Response::default();
    for link in [&verify.link, &approve.link] {
        let token = link.split_once("token=").unwrap().1;
        let body = serde_json::json!({ "token": token }).to_string();
        answer = Browser::default().post(&world, "/v1/email/change/confirm", &body);
    }
    assert_eq!(json(&answer), serde_json::json!({"status": "changed"}));
    // The address of the user is now the same address in its two forms.
    let mut browser = world.session_browser(user, 2);
    let response = browser.post(&world, CHANGE, &email(UNICODE));
    assert_eq!(json(&response)["errors"][0]["code"], "unchanged");
}

#[test]
fn crd_1_an_address_that_is_not_permitted_gets_the_same_response_if_it_is_registered_or_not() {
    for address in REFUSED {
        for path in [SIGN_UP, SIGN_IN, RESET] {
            let body = sign_in_body(address, GOOD);
            let free = World::new();
            let unknown = Browser::default().post(&free, path, &body);
            assert_eq!(
                problem(&unknown),
                (422, String::from("validation_failed")),
                "{path} {address}"
            );
            assert_eq!(
                json(&unknown)["errors"],
                serde_json::json!([{"field": "email", "code": "invalid"}])
            );
            assert_eq!(free.messages(), []);
            // A row with this address exists only if the application wrote it.
            let taken = World::new();
            taken.ports.store.insert_user(User {
                id: fixtures::user_id(1),
                email: Some(Email::new(address)),
                email_verified_at: Some(taken.now()),
                name: None,
            });
            let registered = Browser::default().post(&taken, path, &body);
            assert_eq!(wire(&registered), wire(&unknown), "{path} {address}");
            assert_eq!(taken.messages(), []);
        }
    }
}

#[test]
fn crd_1_an_email_change_refuses_an_address_that_is_not_permitted() {
    for address in REFUSED {
        let world = World::new();
        let user = world.password_user(1, GOOD);
        let mut browser = world.session_browser(user, 1);
        let response = browser.post(&world, CHANGE, &email(address));
        assert_eq!(
            problem(&response),
            (422, String::from("validation_failed")),
            "{address}"
        );
        assert_eq!(
            json(&response)["errors"],
            serde_json::json!([{"field": "email", "code": "invalid"}])
        );
        assert_eq!(world.messages(), []);
    }
}

#[test]
fn crd_1_the_recipient_limit_counts_the_two_forms_of_a_domain_together() {
    let world = World::new();
    for address in [UNICODE, ASCII, UNICODE, ASCII] {
        world.ports.clock.advance(Duration::from_mins(2));
        let response = Browser::default().post(&world, SIGN_UP, &email(address));
        assert_eq!(response.status(), 202);
    }
    // ARC-7: 3 messages in each hour.
    assert_eq!(world.messages().len(), 3);
}

#[test]
fn arc_7_the_limit_of_the_identifier_counts_the_two_forms_of_a_domain_together() {
    let world = World::new();
    let mut codes = Vec::new();
    for n in 1..=11 {
        let address = if n % 2 == 0 { ASCII } else { UNICODE };
        let mut request = Browser::default().request(SIGN_IN, &sign_in_body(address, GOOD));
        // Each request comes from a different client address.
        request
            .extensions_mut()
            .insert(PeerAddress(format!("192.0.2.{n}").parse().unwrap()));
        let response = now_or_never(world.service.handle(request)).unwrap();
        codes.push(response.status().as_u16());
    }
    // ARC-7: 10 requests in each minute for one identifier.
    assert_eq!(codes[..10], [401; 10]);
    assert_eq!(codes[10], 429);
}
