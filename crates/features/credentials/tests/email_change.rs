//! The scenarios of the email change (CRD-6, API-6, SES-6, ADP-20).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;
use std::sync::{Arc, Mutex};

use http::Response;
use pqauth_core::challenge::ChallengePurpose;
use pqauth_core::contracts::{Contracts, KernelEvent, Listener};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::mail::{EmailChangeCause, OutboundEmail};
use pqauth_core::operation::OperationId;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::user::UserStore as _;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_credentials::store::{CredentialStore as _, EmailChangeStep};
use pqauth_http::Buffered;
use pqauth_testkit::now_or_never;
use pqauth_types::UserId;
use world::{Browser, World, json, problem};

const CHANGE: &str = "/v1/email/change";
const CONFIRM: &str = "/v1/email/change/confirm";
const SIGN_IN: &str = "/v1/sign-in/password";
const GOOD: &str = "correct horse battery staple";
const NEW: &str = "new@example.com";

fn email_body(address: &str) -> String {
    serde_json::json!({"email": address}).to_string()
}

fn token_body(token: &str) -> String {
    serde_json::json!({"token": token}).to_string()
}

fn token_of(link: &str) -> String {
    assert!(
        link.starts_with("https://app.example/email-change?token=pqc_"),
        "{link}"
    );
    link.split_once("token=").unwrap().1.to_owned()
}

/// Gives the tokens of the last `EmailChangeVerify` and `EmailChangeApprove` messages.
fn links(world: &World) -> (String, Option<String>) {
    let messages = world.messages();
    let verify = messages.iter().rev().find_map(|message| match message {
        OutboundEmail::EmailChangeVerify(m) => Some(token_of(&m.link)),
        _ => None,
    });
    let approve = messages.iter().rev().find_map(|message| match message {
        OutboundEmail::EmailChangeApprove(m) => Some(token_of(&m.link)),
        _ => None,
    });
    (verify.unwrap(), approve)
}

/// Gives the address of the user `user`.
fn address(world: &World, user: UserId) -> String {
    let found = now_or_never(world.ports.store.find_user(user))
        .unwrap()
        .unwrap()
        .unwrap();
    found.email.unwrap().to_string()
}

/// Answers the link `token` from a new browser.
fn answer(world: &World, token: &str) -> Response<Buffered> {
    Browser::default().post(world, CONFIRM, &token_body(token))
}

#[test]
fn crd_6_an_email_change_needs_a_fresh_session() {
    let world = World::new();
    let user = world.password_user(1, GOOD);
    let mut browser = world.session_browser(user, 1);
    world.ports.clock.advance(Duration::from_mins(16));
    let response = browser.post(&world, CHANGE, &email_body(NEW));
    assert_eq!(
        problem(&response),
        (403, String::from("reauthentication_required"))
    );
    assert_eq!(world.messages(), []);
}

#[test]
fn crd_6_an_email_change_sends_a_link_to_the_new_address_and_a_link_to_the_old_address() {
    let world = World::new();
    let user = world.password_user(1, GOOD);
    let mut browser = world.session_browser(user, 1);
    let response = browser.post(&world, CHANGE, &email_body(NEW));
    assert_eq!(response.status(), 202, "{}", world::text(&response));
    assert_eq!(json(&response), serde_json::json!({}));
    let messages = world.messages();
    let [
        OutboundEmail::EmailChangeVerify(verify),
        OutboundEmail::EmailChangeApprove(approve),
    ] = messages.as_slice()
    else {
        panic!("the outbox does not have the two messages: {messages:?}");
    };
    assert_eq!(verify.to.as_str(), NEW);
    assert_eq!(approve.to.as_str(), "user1@example.com");
    assert_eq!(approve.new_address.as_str(), NEW);
    assert_eq!(
        verify.expires_at.unix_micros() - world.now().unix_micros(),
        3_600_000_000
    );
    assert_ne!(token_of(&verify.link), token_of(&approve.link));
    // CRD-6: until both links get an answer, the old address stays in effect.
    assert_eq!(address(&world, user), "user1@example.com");
}

#[test]
fn crd_6_the_address_changes_only_after_both_links_get_an_answer() {
    for approve_first in [true, false] {
        let world = World::new();
        let user = world.password_user(1, GOOD);
        let mut browser = world.session_browser(user, 1);
        let other = world.session_browser(user, 2);
        world.known_browser(user, 3);
        browser.post(&world, CHANGE, &email_body(NEW));
        let (verify, approve) = links(&world);
        let approve = approve.unwrap();
        let (first, second) = if approve_first {
            (approve, verify)
        } else {
            (verify, approve)
        };
        let response = answer(&world, &first);
        assert_eq!(response.status(), 200, "{}", world::text(&response));
        assert_eq!(json(&response), serde_json::json!({"status": "pending"}));
        assert_eq!(address(&world, user), "user1@example.com");
        let sent = world.messages().len();
        let response = answer(&world, &second);
        assert_eq!(response.status(), 200, "{}", world::text(&response));
        assert_eq!(json(&response), serde_json::json!({"status": "changed"}));
        assert_eq!(address(&world, user), NEW);
        // SES-6: the change revokes the other sessions. The session of the request stays.
        assert_eq!(world.ports.store.session_count(user), 1);
        let session = |browser: &Browser| {
            let request = http::Request::builder()
                .method(http::Method::GET)
                .uri("/v1/session")
                .header(
                    http::header::COOKIE,
                    format!(
                        "__Host-pqauth.session={}",
                        browser.cookie("__Host-pqauth.session").unwrap()
                    ),
                )
                .body(Buffered::from(Vec::new()))
                .unwrap();
            json(&world.send(request))["session"].is_object()
        };
        assert!(session(&browser));
        assert!(!session(&other));
        assert_eq!(world.ports.store.devices(user).len(), 1);
        let messages = world.messages();
        let notices: Vec<(String, String, String, EmailChangeCause)> = messages[sent..]
            .iter()
            .filter_map(|message| match message {
                OutboundEmail::EmailChanged(m) => Some((
                    m.to.to_string(),
                    m.old_address.to_string(),
                    m.new_address.to_string(),
                    m.cause,
                )),
                _ => None,
            })
            .collect();
        let old = String::from("user1@example.com");
        let new = String::from(NEW);
        assert_eq!(
            notices,
            [
                (
                    old.clone(),
                    old.clone(),
                    new.clone(),
                    EmailChangeCause::User
                ),
                (
                    new.clone(),
                    old.clone(),
                    new.clone(),
                    EmailChangeCause::User
                ),
            ]
        );
        let body = serde_json::json!({"email": NEW, "password": GOOD}).to_string();
        let mut known = world.known_browser(user, 4);
        let response = known.post(&world, SIGN_IN, &body);
        assert_eq!(json(&response)["status"], "complete");
    }
}

#[test]
fn crd_6_a_link_of_an_email_change_works_one_time() {
    let world = World::new();
    let user = world.password_user(1, GOOD);
    let mut browser = world.session_browser(user, 1);
    browser.post(&world, CHANGE, &email_body(NEW));
    let (_, approve) = links(&world);
    let approve = approve.unwrap();
    assert_eq!(answer(&world, &approve).status(), 200);
    assert_eq!(
        problem(&answer(&world, &approve)),
        (410, String::from("challenge_consumed"))
    );
    assert_eq!(
        problem(&answer(
            &world,
            "pqc_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        )),
        (401, String::from("invalid_token"))
    );
}

#[test]
fn crd_6_a_new_request_ends_the_earlier_links() {
    let world = World::new();
    let user = world.password_user(1, GOOD);
    let mut browser = world.session_browser(user, 1);
    browser.post(&world, CHANGE, &email_body("first@example.com"));
    let (old_verify, old_approve) = links(&world);
    browser.post(&world, CHANGE, &email_body(NEW));
    let (verify, approve) = links(&world);
    for token in [old_verify, old_approve.unwrap()] {
        assert_eq!(
            problem(&answer(&world, &token)),
            (401, String::from("invalid_token"))
        );
    }
    assert_eq!(answer(&world, &approve.unwrap()).status(), 200);
    assert_eq!(answer(&world, &verify).status(), 200);
    assert_eq!(address(&world, user), NEW);
}

#[test]
fn crd_6_the_links_of_an_email_change_stop_after_one_hour() {
    let world = World::new();
    let user = world.password_user(1, GOOD);
    let mut browser = world.session_browser(user, 1);
    browser.post(&world, CHANGE, &email_body(NEW));
    let (verify, approve) = links(&world);
    assert_eq!(answer(&world, &approve.unwrap()).status(), 200);
    world.ports.clock.advance(Duration::from_mins(60));
    assert_eq!(
        problem(&answer(&world, &verify)),
        (410, String::from("challenge_expired"))
    );
    assert_eq!(address(&world, user), "user1@example.com");
}

#[test]
fn crd_6_an_address_that_was_never_verified_needs_only_the_link_to_the_new_address() {
    let world = World::new();
    let user = world.unverified_password_user(1, GOOD);
    let mut browser = world.session_browser(user, 1);
    let response = browser.post(&world, CHANGE, &email_body(NEW));
    assert_eq!(response.status(), 202, "{}", world::text(&response));
    let (verify, approve) = links(&world);
    assert_eq!(approve, None);
    let response = answer(&world, &verify);
    assert_eq!(json(&response), serde_json::json!({"status": "changed"}));
    assert_eq!(address(&world, user), NEW);
    let found = now_or_never(world.ports.store.find_user(user))
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(found.email_verified_at.is_some());
}

#[test]
fn crd_6_the_response_is_the_same_if_the_new_address_belongs_to_another_account() {
    let taken = World::new();
    let user = taken.password_user(1, GOOD);
    taken.user(2);
    let free = World::new();
    free.password_user(1, GOOD);
    let mut browser = taken.session_browser(user, 1);
    let first = browser.post(&taken, CHANGE, &email_body("user2@example.com"));
    let mut other = free.session_browser(user, 1);
    let second = other.post(&free, CHANGE, &email_body("user2@example.com"));
    assert_eq!(first.status(), second.status());
    assert_eq!(first.body().bytes(), second.body().bytes());
    assert_eq!(taken.messages().len(), free.messages().len());
    // The address stays with the other account.
    let (verify, approve) = links(&taken);
    assert_eq!(answer(&taken, &approve.unwrap()).status(), 200);
    assert_eq!(
        problem(&answer(&taken, &verify)),
        (409, String::from("already_exists"))
    );
    assert_eq!(address(&taken, user), "user1@example.com");
}

#[test]
fn crd_6_an_email_change_refuses_a_text_that_is_not_an_address() {
    let world = World::new();
    let user = world.password_user(1, GOOD);
    let mut browser = world.session_browser(user, 1);
    let response = browser.post(&world, CHANGE, &email_body("not an address"));
    assert_eq!(problem(&response), (422, String::from("validation_failed")));
    assert_eq!(world.messages(), []);
}

/// Asks for a password reset of the user 1, and gives the token of the link (CRD-5).
fn reset_token(world: &World) -> String {
    let body = serde_json::json!({"email": "user1@example.com"}).to_string();
    let response = Browser::default().post(world, "/v1/password/reset-request", &body);
    assert_eq!(response.status(), 202);
    let messages = world.messages();
    let Some(OutboundEmail::PasswordReset(message)) = messages.last() else {
        panic!("the outbox has no PasswordReset message: {messages:?}");
    };
    message.link.split_once("token=").unwrap().1.to_owned()
}

/// Asks the check route of the password reset about `token`, and gives the status.
fn reset_check(world: &World, token: &str) -> u16 {
    Browser::default()
        .post(world, "/v1/password/reset-check", &token_body(token))
        .status()
        .as_u16()
}

#[test]
fn crd_6_an_applied_email_change_ends_each_open_reset_link() {
    let world = World::new();
    let user = world.password_user(1, GOOD);
    let reset = reset_token(&world);
    let mut browser = world.session_browser(user, 1);
    browser.post(&world, CHANGE, &email_body(NEW));
    let (verify, approve) = links(&world);
    answer(&world, &approve.unwrap());
    // The reset link stays open until the change applies.
    assert_eq!(reset_check(&world, &reset), 200);
    let response = answer(&world, &verify);
    assert_eq!(json(&response), serde_json::json!({"status": "changed"}));
    assert_eq!(reset_check(&world, &reset), 410);
}

#[test]
fn crd_6_set_email_ends_each_open_reset_link() {
    let world = World::new();
    let user = world.password_user(1, GOOD);
    let reset = reset_token(&world);
    assert_eq!(reset_check(&world, &reset), 200);
    now_or_never(
        world
            .auth
            .users()
            .set_email(user, pqauth_types::Email::new(NEW)),
    )
    .unwrap()
    .unwrap();
    assert_eq!(reset_check(&world, &reset), 410);
}

#[test]
fn crd_6_a_user_with_no_old_address_gets_the_notice_at_the_new_address() {
    let world = World::new();
    let user = pqauth_testkit::fixtures::user_id(1);
    world.ports.store.insert_user(pqauth_core::user::User {
        id: user,
        email: None,
        email_verified_at: None,
        name: None,
    });
    let mut browser = world.session_browser(user, 1);
    let response = browser.post(&world, CHANGE, &email_body(NEW));
    assert_eq!(response.status(), 202, "{}", world::text(&response));
    let (verify, approve) = links(&world);
    assert_eq!(approve, None);
    let response = answer(&world, &verify);
    assert_eq!(json(&response), serde_json::json!({"status": "changed"}));
    let notices: Vec<_> = world
        .messages()
        .into_iter()
        .filter_map(|message| match message {
            OutboundEmail::EmailChanged(notice) => Some(notice),
            _ => None,
        })
        .collect();
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert_eq!(notices[0].to.as_str(), NEW);
    assert_eq!(notices[0].new_address.as_str(), NEW);
    assert_eq!(notices[0].cause, EmailChangeCause::User);
}

/// Starts a sign-in of the user 1 from a browser that is not a known device, and gives the
/// browser, the challenge and the token of its confirmation link (SES-10).
fn pending_confirmation(world: &World) -> (world::Browser, String, String) {
    let mut attacker = world::Browser::default();
    let body = serde_json::json!({"email": "user1@example.com", "password": GOOD}).to_string();
    let response = attacker.post(world, SIGN_IN, &body);
    assert_eq!(json(&response)["status"], "challenge_required");
    let (challenge, token) = world::confirmation_link(world);
    (attacker, challenge, token)
}

#[test]
fn crd_6_set_email_ends_each_pending_device_confirmation() {
    let world = World::new();
    let user = world.password_user(1, GOOD);
    let (mut attacker, challenge, token) = pending_confirmation(&world);
    now_or_never(
        world
            .auth
            .users()
            .set_email(user, pqauth_types::Email::new(NEW)),
    )
    .unwrap()
    .unwrap();
    let response = world::confirm_device(&world, &mut attacker, &challenge, &token);
    assert_eq!(
        problem(&response),
        (410, String::from("challenge_consumed")),
        "{}",
        world::text(&response)
    );
    assert!(attacker.cookie("__Host-pqauth.session").is_none());
    assert_eq!(world.ports.store.session_count(user), 0);
    assert_eq!(world.ports.store.devices(user).len(), 0);
}

#[test]
fn crd_6_an_applied_email_change_ends_each_pending_device_confirmation() {
    let world = World::new();
    let user = world.password_user(1, GOOD);
    let (mut attacker, challenge, token) = pending_confirmation(&world);
    let mut browser = world.session_browser(user, 1);
    browser.post(&world, CHANGE, &email_body(NEW));
    let (verify, approve) = links(&world);
    answer(&world, &approve.unwrap());
    let response = answer(&world, &verify);
    assert_eq!(json(&response), serde_json::json!({"status": "changed"}));
    let response = world::confirm_device(&world, &mut attacker, &challenge, &token);
    assert_eq!(
        problem(&response),
        (410, String::from("challenge_consumed")),
        "{}",
        world::text(&response)
    );
    assert!(attacker.cookie("__Host-pqauth.session").is_none());
    // SES-6: only the session of the request stays.
    assert_eq!(world.ports.store.session_count(user), 1);
    assert_eq!(world.ports.store.devices(user).len(), 0);
}

/// Signs in the user 1 with an address that is not verified, and gives the token of the
/// verification link that sign-in sends again (SES-11, CRD-4).
fn verification_token(world: &World) -> String {
    let body = serde_json::json!({"email": "user1@example.com", "password": GOOD}).to_string();
    let response = world::Browser::default().post(world, SIGN_IN, &body);
    assert_eq!(
        problem(&response),
        (403, String::from("email_not_verified"))
    );
    world.verify_token()
}

/// Answers the verification link `token` from a new browser, and gives the browser and the
/// response.
fn verify_link(world: &World, token: &str) -> (world::Browser, Response<Buffered>) {
    let mut browser = world::Browser::default();
    let response = browser.post(world, "/v1/email/verify", &token_body(token));
    (browser, response)
}

#[test]
fn crd_6_set_email_ends_each_open_verification_link() {
    let world = World::new();
    let user = world.unverified_password_user(1, GOOD);
    let token = verification_token(&world);
    now_or_never(
        world
            .auth
            .users()
            .set_email(user, pqauth_types::Email::new(NEW)),
    )
    .unwrap()
    .unwrap();
    let (browser, response) = verify_link(&world, &token);
    assert_eq!(
        problem(&response),
        (410, String::from("challenge_expired")),
        "{}",
        world::text(&response)
    );
    assert!(browser.cookie("__Host-pqauth.device").is_none());
    assert_eq!(world.ports.store.devices(user).len(), 0);
}

#[test]
fn crd_6_an_applied_email_change_ends_each_open_verification_link() {
    let world = World::new();
    let user = world.unverified_password_user(1, GOOD);
    let token = verification_token(&world);
    let mut browser = world.session_browser(user, 1);
    browser.post(&world, CHANGE, &email_body(NEW));
    let (verify, approve) = links(&world);
    if let Some(approve) = approve {
        answer(&world, &approve);
    }
    let response = answer(&world, &verify);
    assert_eq!(json(&response), serde_json::json!({"status": "changed"}));
    let (browser, response) = verify_link(&world, &token);
    assert_eq!(
        problem(&response),
        (410, String::from("challenge_expired")),
        "{}",
        world::text(&response)
    );
    assert!(browser.cookie("__Host-pqauth.device").is_none());
    assert_eq!(world.ports.store.devices(user).len(), 0);
}

#[test]
fn ses_11_a_verification_link_that_changes_no_row_gives_no_known_device() {
    use pqauth_credentials::store::CredentialStore as _;
    let world = World::new();
    let user = world.unverified_password_user(1, GOOD);
    let token = verification_token(&world);
    // A different write verified the address before the link gets its answer.
    now_or_never(world.ports.store.mark_email_verified(user, world.now()))
        .unwrap()
        .unwrap();
    let (browser, response) = verify_link(&world, &token);
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_token")),
        "{}",
        world::text(&response)
    );
    assert!(browser.cookie("__Host-pqauth.device").is_none());
    assert!(browser.cookie("__Host-pqauth.session").is_none());
    assert_eq!(world.ports.store.devices(user).len(), 0);
}

/// Makes sure that the description of the POST route `path` declares the code of each
/// problem in `problems` (API-3, API-10).
fn assert_declared(world: &World, path: &str, problems: &[(u16, String)]) {
    let declared = world::declared(world, path);
    for (status, code) in problems {
        assert!(
            declared.contains(&code.as_str()),
            "{path} gives {status} {code}, but its description does not declare it"
        );
    }
}

#[test]
fn api_10_crd_6_the_email_change_request_declares_each_error_that_it_gives() {
    let world = World::new();
    let user = world.password_user(1, GOOD);
    let mut browser = world.session_browser(user, 1);
    let mut problems = Vec::new();
    problems.push(problem(&Browser::default().post(
        &world,
        CHANGE,
        &email_body(NEW),
    )));
    problems.push(problem(&browser.post(
        &world,
        CHANGE,
        &email_body("user1@example.com"),
    )));
    let response = browser.post(&world, CHANGE, &email_body(NEW));
    assert_eq!(response.status(), 202, "{}", world::text(&response));
    // ARC-7: the fourth request of the send class in one minute.
    problems.push(problem(&browser.post(&world, CHANGE, &email_body(NEW))));
    world.ports.clock.advance(Duration::from_mins(16));
    problems.push(problem(&browser.post(&world, CHANGE, &email_body(NEW))));
    let codes: Vec<&str> = problems.iter().map(|(_, code)| code.as_str()).collect();
    assert_eq!(
        codes,
        [
            "unauthenticated",
            "validation_failed",
            "rate_limited",
            "reauthentication_required"
        ]
    );
    assert_declared(&world, CHANGE, &problems);
}

#[test]
fn api_10_crd_6_the_email_change_confirmation_declares_each_error_that_it_gives() {
    let world = World::new();
    let user = world.password_user(1, GOOD);
    world.user(2);
    let mut browser = world.session_browser(user, 1);
    browser.post(&world, CHANGE, &email_body("user2@example.com"));
    let (verify, approve) = links(&world);
    let approve = approve.unwrap();
    assert_eq!(answer(&world, &approve).status(), 200);
    let mut problems = vec![
        problem(&answer(&world, &approve)),
        problem(&answer(&world, &verify)),
        problem(&answer(
            &world,
            "pqc_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        )),
    ];
    world.ports.clock.advance(Duration::from_mins(60));
    problems.push(problem(&answer(&world, &verify)));
    // ARC-7: the requests of the token class in one minute, until the limit applies.
    let limited = (0..40)
        .map(|_| problem(&answer(&world, &verify)))
        .find(|(status, _)| *status == 429)
        .unwrap();
    problems.push(limited);
    let codes: Vec<&str> = problems.iter().map(|(_, code)| code.as_str()).collect();
    assert_eq!(
        codes,
        [
            "challenge_consumed",
            "already_exists",
            "invalid_token",
            "challenge_expired",
            "rate_limited"
        ]
    );
    assert_declared(&world, CONFIRM, &problems);
}

#[test]
fn api_10_ses_11_a_verification_link_that_changes_no_row_gives_a_declared_error() {
    use pqauth_credentials::store::CredentialStore as _;
    let world = World::new();
    let user = world.unverified_password_user(1, GOOD);
    let token = verification_token(&world);
    now_or_never(world.ports.store.mark_email_verified(user, world.now()))
        .unwrap()
        .unwrap();
    let (_, response) = verify_link(&world, &token);
    let problems = [problem(&response)];
    assert_eq!(problems[0], (401, String::from("invalid_token")));
    assert_declared(&world, "/v1/email/verify", &problems);
}

/// A session can have two requests at the same time. If the change of the first request applies
/// during the second one, the approval must not go to the mailbox that the first change replaced.
#[test]
fn crd_6_a_change_of_the_address_during_a_change_request_sends_no_link() {
    let entropy = pqauth_testkit::RacingEntropy::with_seed(1);
    let racing = entropy.clone();
    let world = World::with(|config| config, |builder| builder.entropy(racing));
    let user = world.password_user(1, GOOD);
    let mut browser = world.session_browser(user, 1);
    browser.post(&world, CHANGE, &email_body(NEW));
    let (_, approve) = links(&world);
    assert_eq!(answer(&world, &approve.unwrap()).status(), 200);
    let sent = world.messages().len();
    let (store, at) = (world.ports.store.clone(), world.now());
    let verify = world
        .ports
        .store
        .challenges()
        .into_iter()
        .find(|row| row.purpose == ChallengePurpose::EmailChangeVerify)
        .unwrap();
    entropy.before_next_token(move || {
        let applied = now_or_never(store.answer_email_change(user, verify.id, at)).unwrap();
        assert!(matches!(applied, Ok(EmailChangeStep::Applied { .. })));
    });
    let response = browser.post(&world, CHANGE, &email_body("third@example.com"));
    // The answer to the client stays the same.
    assert_eq!(response.status(), 202, "{}", world::text(&response));
    assert_eq!(json(&response), serde_json::json!({}));
    assert_eq!(address(&world, user), NEW);
    let messages = world.messages();
    assert_eq!(messages.len(), sent, "{messages:?}");
    let now = world.now();
    let mut open = world.ports.store.challenges();
    open.retain(|row| row.consumed_at.is_none() && row.expires_at > now);
    assert_eq!(open.len(), 0, "{open:?}");
}

// DELETE /v1/email/change

/// Cancels the pending change with the cookies of `browser`.
fn cancel(world: &World, browser: &Browser) -> Response<Buffered> {
    let mut request = browser.request(CHANGE, "");
    *request.method_mut() = http::Method::DELETE;
    request.headers_mut().remove("content-type");
    world.send(request)
}

#[test]
fn crd_6_a_cancel_ends_the_two_links_of_the_change() {
    let world = World::new();
    let user = world.password_user(1, GOOD);
    let mut browser = world.session_browser(user, 1);
    browser.post(&world, CHANGE, &email_body(NEW));
    let (verify, approve) = links(&world);
    let approve = approve.unwrap();
    // One of the links already has an answer.
    assert_eq!(answer(&world, &approve).status(), 200);
    let response = cancel(&world, &browser);
    assert_eq!(response.status(), 204, "{}", world::text(&response));
    assert_eq!(world::text(&response), "");
    assert_eq!(response.headers()["cache-control"], "no-store");
    for token in [&verify, &approve] {
        let response = answer(&world, token);
        assert_eq!(problem(&response), (401, String::from("invalid_token")));
    }
    assert_eq!(address(&world, user), "user1@example.com");
    // A second cancel gives the same answer. A new request operates.
    assert_eq!(cancel(&world, &browser).status(), 204);
    browser.post(&world, CHANGE, &email_body("other@example.com"));
    let (verify, approve) = links(&world);
    assert_eq!(answer(&world, &verify).status(), 200);
    assert_eq!(answer(&world, &approve.unwrap()).status(), 200);
    assert_eq!(address(&world, user), "other@example.com");
}

#[test]
fn crd_6_a_cancel_with_no_pending_change_is_204_and_changes_no_other_user() {
    let world = World::new();
    let user = world.password_user(1, GOOD);
    let other = world.password_user(2, GOOD);
    let mut browser = world.session_browser(user, 1);
    browser.post(&world, CHANGE, &email_body(NEW));
    let (verify, _) = links(&world);
    assert_eq!(
        cancel(&world, &world.session_browser(other, 2)).status(),
        204
    );
    assert_eq!(answer(&world, &verify).status(), 200);
}

#[test]
fn crd_6_a_cancel_needs_a_session_and_not_a_fresh_session() {
    let world = World::new();
    let user = world.password_user(1, GOOD);
    let browser = world.session_browser(user, 1);
    world.ports.clock.advance(Duration::from_mins(16));
    assert_eq!(cancel(&world, &browser).status(), 204);
    let response = cancel(&world, &Browser::default());
    assert_eq!(problem(&response), (401, String::from("unauthenticated")));
    // STO-19: the session of a deleted account does not operate.
    now_or_never(world.ports.store.delete_user(user, world.now()))
        .unwrap()
        .unwrap();
    let response = cancel(&world, &browser);
    assert_eq!(problem(&response), (401, String::from("unauthenticated")));
}

/// A feature that keeps each kernel event.
struct Listening(Arc<Mutex<Vec<KernelEvent>>>);

impl Listener for Listening {
    fn on<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        event: &'a KernelEvent,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        self.0.lock().unwrap().push(event.clone());
        Box::pin(async { Ok(()) })
    }
}

impl Feature for Listening {
    fn id(&self) -> FeatureId {
        FeatureId::Admin
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.listener(Arc::new(Self(self.0.clone())));
    }

    fn call<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _op: OperationId,
        _input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        Box::pin(async { Err(AuthError::new(ErrorCode::NotFound)) })
    }
}

/// Makes a world with a log of the kernel events.
fn listening() -> (World, Arc<Mutex<Vec<KernelEvent>>>) {
    let events = Arc::new(Mutex::new(Vec::new()));
    let log = events.clone();
    let world = World::with(
        |config| config,
        move |builder| builder.feature(Listening(log)),
    );
    (world, events)
}

/// OAP-12: the OAuth provider revokes the grants of the user after this event.
#[test]
fn crd_6_oap_12_only_the_last_answer_gives_the_listeners_an_event_for_the_address() {
    let (world, events) = listening();
    let seen = || events.lock().unwrap().clone();
    let user = world.password_user(1, GOOD);
    let mut browser = world.session_browser(user, 1);
    world.session_browser(user, 2);
    browser.post(&world, CHANGE, &email_body(NEW));
    let (verify, approve) = links(&world);
    let response = answer(&world, &approve.unwrap());
    assert_eq!(json(&response), serde_json::json!({"status": "pending"}));
    assert_eq!(seen(), []);
    let response = answer(&world, &verify);
    assert_eq!(json(&response), serde_json::json!({"status": "changed"}));
    let expected = |seen: &[KernelEvent]| matches!(seen, [KernelEvent::SessionRevoked(_), KernelEvent::EmailChanged(changed)] if *changed == user);
    assert!(expected(&seen()), "{:?}", seen());
    // A second answer changes nothing.
    assert_eq!(answer(&world, &verify).status(), 401);
    assert_eq!(seen().len(), 2);
}

/// CRD-6: if the current address was never verified, the change has only one link.
#[test]
fn crd_6_oap_12_the_answer_of_the_new_address_alone_gives_the_listeners_one_event() {
    let (world, events) = listening();
    let seen = || events.lock().unwrap().clone();
    let user = world.unverified_password_user(1, GOOD);
    world.user(2);
    let mut browser = world.session_browser(user, 1);
    // A different user has the address. The write fails, thus there is no event.
    browser.post(&world, CHANGE, &email_body("user2@example.com"));
    let (verify, approve) = links(&world);
    assert_eq!(approve, None);
    assert_eq!(answer(&world, &verify).status(), 409);
    assert_eq!(seen(), []);
    browser.post(&world, CHANGE, &email_body(NEW));
    let (verify, approve) = links(&world);
    assert_eq!(approve, None);
    assert_eq!(seen(), []);
    let response = answer(&world, &verify);
    assert_eq!(json(&response), serde_json::json!({"status": "changed"}));
    assert_eq!(address(&world, user), NEW);
    assert_eq!(seen(), [KernelEvent::EmailChanged(user)]);
}

#[test]
fn crd_6_oap_12_a_change_that_does_not_apply_gives_the_listeners_no_event() {
    let (world, events) = listening();
    let user = world.password_user(1, GOOD);
    world.user(2);
    let mut browser = world.session_browser(user, 1);
    // A different user has the address.
    browser.post(&world, CHANGE, &email_body("user2@example.com"));
    let (verify, approve) = links(&world);
    assert_eq!(answer(&world, &approve.unwrap()).status(), 200);
    assert_eq!(answer(&world, &verify).status(), 409);
    // A new request cancels the earlier change. Then the new change expires.
    browser.post(&world, CHANGE, &email_body(NEW));
    assert_eq!(answer(&world, &verify).status(), 401);
    let (verify, approve) = links(&world);
    assert_eq!(answer(&world, &approve.unwrap()).status(), 200);
    world.ports.clock.advance(Duration::from_mins(60));
    assert_eq!(answer(&world, &verify).status(), 410);
    assert_eq!(address(&world, user), "user1@example.com");
    assert_eq!(*events.lock().unwrap(), []);
}
