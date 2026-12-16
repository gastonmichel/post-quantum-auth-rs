//! The scenarios of `POST /v1/email/verification-request` (CRD-4, ARC-7, ARC-13, QA-7).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;
use std::sync::Arc;

use http::Response;
use pqauth_core::challenge::{Challenge, ChallengeStore as _};
use pqauth_core::contracts::{AccountStatus, Contracts, Disabled};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::limits::{Limit, RateLimits};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::operation::OperationId;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::user::{User, UserStore as _};
use pqauth_core::users::SignUpMode;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_credentials::store::{CredentialStore as _, PendingSignUp};
use pqauth_http::Buffered;
use pqauth_testkit::MemoryStore;
use pqauth_testkit::now_or_never;
use pqauth_types::{Email, UserId};
use world::{Browser, Hooked, SecondRequest, World, json, problem, text};

const REQUEST: &str = "/v1/email/verification-request";
const SIGN_UP: &str = "/v1/sign-up/password";
const VERIFY: &str = "/v1/email/verify";
const GOOD: &str = "correct horse battery staple";
const ADA: &str = "ada@example.com";

fn email(address: &str) -> String {
    serde_json::json!({ "email": address }).to_string()
}

fn ask(world: &World, address: &str) -> Response<Buffered> {
    let response = Browser::default().post(world, REQUEST, &email(address));
    assert_eq!(response.status(), 202, "{}", text(&response));
    assert_eq!(response.headers()["cache-control"], "no-store");
    response
}

/// Signs up `ada@example.com` in a new browser, and gives the browser and the token of the link.
fn signed_up(world: &World) -> (Browser, String) {
    let mut browser = Browser::default();
    let body = r#"{"email":"ada@example.com","name":"Ada"}"#;
    assert_eq!(browser.post(world, SIGN_UP, body).status(), 202);
    (browser, world.verify_token())
}

fn verify(world: &World, browser: &mut Browser, token: &str) -> Response<Buffered> {
    let body = serde_json::json!({ "token": token, "password": GOOD }).to_string();
    browser.post(world, VERIFY, &body)
}

#[test]
fn crd_4_the_answer_of_a_verification_request_is_equal_and_only_a_waiting_address_gets_a_link() {
    let wire = |response: &Response<Buffered>| {
        let mut headers = response.headers().clone();
        headers.remove("x-request-id");
        (response.status(), headers, text(response))
    };
    let mut answers = Vec::new();
    // An unknown address, a verified address, a user who waits, and a sign-up that waits.
    for (case, address) in [
        ("unknown", "nobody@example.com"),
        ("verified", "user1@example.com"),
        ("unverified user", "user2@example.com"),
        ("pending sign-up", ADA),
    ] {
        let world = World::new();
        world.password_user(1, GOOD);
        world.unverified_password_user(2, GOOD);
        signed_up(&world);
        let before = world.messages().len();
        let response = ask(&world, address);
        // QA-7: the request does no work before the answer, and it gives each address one task.
        assert_eq!(world.ports.outbox.messages().len(), before, "{case}");
        assert_eq!(world.ports.spawner.pending(), 1, "{case}");
        assert!(response.headers().get("set-cookie").is_none());
        answers.push(wire(&response));
        let messages = world.messages();
        let sent: Vec<&str> = messages[before..]
            .iter()
            .map(|message| match message {
                OutboundEmail::VerifyEmail(message) => message.to.as_str(),
                other => panic!("{case}: {other:?}"),
            })
            .collect();
        let expected: &[&str] = match case {
            "unknown" | "verified" => &[],
            _ => &[address],
        };
        assert_eq!(sent, expected, "{case}");
    }
    assert_eq!(answers[0].2, "{}");
    assert!(answers.iter().all(|answer| *answer == answers[0]));
}

#[test]
fn crd_4_the_new_link_of_a_sign_up_ends_the_earlier_link_and_keeps_the_browser_and_the_name() {
    let world = World::new();
    let (mut browser, first) = signed_up(&world);
    ask(&world, "ADA@example.com");
    let second = world.verify_token();
    assert_ne!(first, second);
    let response = verify(&world, &mut browser.clone(), &first);
    assert_eq!(problem(&response).1, "challenge_expired");
    let response = verify(&world, &mut browser, &second);
    assert_eq!(response.status(), 200, "{}", text(&response));
    let output = json(&response);
    assert_eq!(output["status"], "complete");
    assert_eq!(output["user"]["name"], "Ada");
    assert_eq!(output["user"]["email"], ADA);
    // The sign-up is complete. Thus the address gets no other link.
    let sent = world.messages().len();
    ask(&world, ADA);
    assert_eq!(world.messages().len(), sent);
}

#[test]
fn crd_4_a_sign_up_with_an_expired_link_gets_a_new_link() {
    let world = World::new();
    let (_, first) = signed_up(&world);
    world.ports.clock.advance(Duration::from_mins(61));
    ask(&world, ADA);
    let second = world.verify_token();
    assert_ne!(first, second);
    let response = verify(&world, &mut Browser::default(), &second);
    assert_eq!(json(&response)["status"], "verified");
}

#[test]
fn crd_4_the_new_link_of_an_unverified_user_ends_the_earlier_link() {
    let world = World::new();
    world.unverified_password_user(1, GOOD);
    ask(&world, "user1@example.com");
    let first = world.verify_token();
    ask(&world, "user1@example.com");
    let second = world.verify_token();
    let response = verify(&world, &mut Browser::default(), &first);
    assert_eq!(problem(&response).1, "challenge_expired");
    let response = verify(&world, &mut Browser::default(), &second);
    assert_eq!(json(&response)["status"], "verified");
}

#[test]
fn arc_7_a_verification_request_over_the_limit_of_the_recipient_keeps_the_earlier_link() {
    let limits = RateLimits {
        recipient: Limit::new(2, Duration::from_hours(1)),
        ..RateLimits::default()
    };
    let world = World::with(|config| config, |builder| builder.rate_limits(limits));
    let (mut browser, _) = signed_up(&world);
    ask(&world, ADA);
    let last = world.verify_token();
    let sent = world.messages().len();
    ask(&world, ADA);
    assert_eq!(world.messages().len(), sent);
    assert_eq!(verify(&world, &mut browser, &last).status(), 200);
}

#[test]
fn arc_7_a_verification_request_has_the_address_limit_of_the_class_send() {
    let world = World::new();
    let limited = (0..1_000).find_map(|n| {
        let address = email(&format!("a{n}@example.com"));
        let response = Browser::default().post(&world, REQUEST, &address);
        (response.status() != 202).then_some(response)
    });
    let response = limited.unwrap();
    assert_eq!(problem(&response), (429, String::from("rate_limited")));
    let declared = world::declared(&world, REQUEST);
    assert_eq!(declared, ["validation_failed", "rate_limited"]);
}

#[test]
fn crd_1_a_verification_request_refuses_a_text_that_is_not_an_address() {
    let world = World::new();
    let response = Browser::default().post(&world, REQUEST, &email("ada"));
    assert_eq!(problem(&response), (422, String::from("validation_failed")));
    assert_eq!(json(&response)["errors"][0]["field"], "email");
}

#[test]
fn sto_19_the_address_of_a_deleted_account_gets_no_verification_link() {
    let world = World::new();
    let user = world.unverified_password_user(1, GOOD);
    now_or_never(world.ports.store.delete_user(user, world.now()))
        .unwrap()
        .unwrap();
    ask(&world, "user1@example.com");
    assert_eq!(world.messages(), []);
}

#[test]
fn arc_13_a_pending_sign_up_that_the_mode_does_not_permit_gets_no_link() {
    for mode in [SignUpMode::Closed, SignUpMode::InvitationOnly] {
        let world = World::with(|config| config, |builder| builder.sign_up_mode(mode));
        // The application changed the mode after the sign-up.
        let open = World::new();
        let (_, token) = signed_up(&open);
        let token = pqauth_crypto::token::SecretToken::parse(
            pqauth_crypto::token::TokenKind::OneTime,
            &token,
        )
        .unwrap();
        let digest = pqauth_crypto::token::digest(&token);
        let (challenge, pending): (_, PendingSignUp) =
            now_or_never(open.ports.store.find_pending_sign_up(&digest))
                .unwrap()
                .unwrap()
                .unwrap();
        now_or_never(
            world
                .ports
                .store
                .replace_pending_sign_up(&challenge, &pending),
        )
        .unwrap()
        .unwrap();
        let ada = Email::new(ADA);
        let newest = now_or_never(world.ports.store.find_newest_pending_sign_up(&ada));
        assert!(newest.unwrap().unwrap().is_some());
        ask(&world, ADA);
        assert_eq!(world.messages(), [], "{mode:?}");
    }
}

/// A feature that disables each account (ADM-2).
struct Disables;

impl AccountStatus for Disables {
    fn disabled<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<Option<Disabled>, AuthError>> {
        Box::pin(async { Ok(Some(Disabled { until: None })) })
    }
}

impl Feature for Disables {
    fn id(&self) -> FeatureId {
        FeatureId::Admin
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.account_status(Arc::new(Self));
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

#[test]
fn adm_2_a_disabled_account_gets_no_verification_link() {
    let world = World::with(|config| config, |builder| builder.feature(Disables));
    world.unverified_password_user(1, GOOD);
    ask(&world, "user1@example.com");
    assert_eq!(world.messages(), []);
}

/// A world in which a second request comes between the read and the write of a new link.
fn racing() -> (World, SecondRequest) {
    let second = SecondRequest::default();
    let request = second.clone();
    let world = World::with_store(move |memory| Hooked::racing(memory, request));
    (world, second)
}

/// Gives the newest pending sign-up of `ada@example.com`.
fn newest(store: &MemoryStore) -> (Challenge, PendingSignUp) {
    let ada = Email::new(ADA);
    let found = now_or_never(store.find_newest_pending_sign_up(&ada));
    found.unwrap().unwrap().unwrap()
}

/// Sends the request for `address`, and shows that the server wrote no link and sent no
/// message. `written` is the count of the challenges that the second request writes.
fn assert_no_new_link(world: &World, second: &SecondRequest, address: &str, written: usize) {
    let messages = world.messages().len();
    let challenges = world.ports.store.challenges().len();
    ask(world, address);
    assert_eq!(world.messages().len(), messages);
    assert!(second.ran());
    assert_eq!(world.ports.store.challenges().len(), challenges + written);
}

#[test]
fn crd_4_a_request_for_a_new_link_does_not_replace_a_newer_sign_up() {
    let (world, second) = racing();
    signed_up(&world);
    // A different browser signs up with the same address, after the server read the sign-up.
    let other = World::new();
    let body = r#"{"email":"ada@example.com","name":"Eve"}"#;
    other.ports.clock.advance(Duration::from_secs(1));
    let mut browser = Browser::default();
    assert_eq!(browser.post(&other, SIGN_UP, body).status(), 202);
    let (mut challenge, sign_up) = newest(&other.ports.store);
    challenge.secret_digest = Some(pqauth_core::store::TokenDigest::from_bytes([7; 32]));
    let expires_at = challenge.expires_at;
    second.set(move |store| {
        let written = now_or_never(store.replace_pending_sign_up(&challenge, &sign_up));
        assert_eq!(written, Some(Ok(())));
    });
    assert_no_new_link(&world, &second, ADA, 1);
    let (challenge, sign_up) = newest(&world.ports.store);
    assert_eq!(sign_up.name.as_deref(), Some("Eve"));
    assert_eq!(challenge.expires_at, expires_at);
}

#[test]
fn crd_4_a_request_for_a_new_link_writes_nothing_after_the_sign_up_ended() {
    // The steps of a verification: the claim of the link, then the account. A different flow
    // can also write an account with the address.
    for (claim, account) in [(true, false), (true, true), (false, true)] {
        let (world, second) = racing();
        signed_up(&world);
        let now = world.now();
        second.set(move |store| {
            let (challenge, _) = newest(store);
            if claim {
                let claimed = now_or_never(store.claim_challenge(challenge.id, now));
                assert_eq!(claimed, Some(Ok(true)));
            }
            if account {
                let user = User {
                    id: pqauth_testkit::fixtures::user_id(1),
                    email: Some(Email::new("Ada@example.com")),
                    email_verified_at: Some(now),
                    name: None,
                };
                let created = now_or_never(store.create_user(&user, now));
                assert_eq!(created, Some(Ok(())));
            }
        });
        assert_no_new_link(&world, &second, ADA, 0);
    }
}

#[test]
fn crd_4_a_request_for_a_new_link_writes_nothing_after_the_address_of_the_user_changed() {
    for address in [None, Some("new@example.com")] {
        let (world, second) = racing();
        let user = world.unverified_password_user(1, GOOD);
        second.set(world::address_changes(user, address, world.now()));
        assert_no_new_link(&world, &second, "user1@example.com", 0);
    }
}
