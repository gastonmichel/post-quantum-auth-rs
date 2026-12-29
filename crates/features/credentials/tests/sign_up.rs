//! The scenarios of sign-up (CRD-1, CRD-4).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use pqauth_core::challenge::Challenge;
use pqauth_core::mail::OutboundEmail;
use pqauth_core::ports::BoxFuture;
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::User;
use pqauth_credentials::store::{CredentialStore, PendingSignUp, StoredPassword};
use pqauth_types::{ChallengeId, Email, Timestamp, UserId};
use serde_json::json;
use world::{Browser, World, json};

const SIGN_UP: &str = "/v1/sign-up/password";

#[test]
fn crd_1_sign_up_gives_202_verification_required_and_sends_a_verify_email_message() {
    let world = World::new();
    let response = Browser::default().post(&world, SIGN_UP, r#"{"email":"ada@example.com"}"#);
    assert_eq!(response.status(), 202);
    assert_eq!(json(&response), json!({"status": "verification_required"}));
    let messages = world.messages();
    let [OutboundEmail::VerifyEmail(message)] = messages.as_slice() else {
        panic!("{messages:?}");
    };
    assert_eq!(message.to, Email::new("ada@example.com"));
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
fn crd_1_sign_up_gives_the_same_response_for_a_registered_address() {
    let new = World::new();
    let registered = World::new();
    registered.user(1);
    let body = r#"{"email":"user1@example.com","name":"Ada"}"#;
    let first = Browser::default().post(&new, SIGN_UP, body);
    let second = Browser::default().post(&registered, SIGN_UP, body);
    assert_eq!(first.status(), 202);
    // QA-4: the two responses are the same byte for byte: status, headers and body.
    assert_eq!(wire(&first), wire(&second));
    assert!(matches!(
        new.messages().as_slice(),
        [OutboundEmail::VerifyEmail(_)]
    ));
    assert!(matches!(
        registered.messages().as_slice(),
        [OutboundEmail::AccountExists(_)]
    ));
}

#[test]
fn crd_1_the_account_exists_message_links_to_the_sign_in_page() {
    let world = World::new();
    world.user(1);
    Browser::default().post(&world, SIGN_UP, r#"{"email":"USER1@example.com"}"#);
    let messages = world.messages();
    let [OutboundEmail::AccountExists(message)] = messages.as_slice() else {
        panic!("{messages:?}");
    };
    assert_eq!(
        message.link,
        format!("{}/sign-in", pqauth_testkit::fixtures::BASE_URL)
    );
    assert_eq!(message.display_name.as_deref(), Some("User 1"));
    assert!(!message.link.contains("token="));
}

#[test]
fn crd_4_the_verify_email_link_opens_the_page_of_the_application_with_a_token() {
    let world = World::new();
    Browser::default().post(&world, SIGN_UP, r#"{"email":"ada@example.com"}"#);
    let messages = world.messages();
    let [OutboundEmail::VerifyEmail(message)] = messages.as_slice() else {
        panic!("{messages:?}");
    };
    let page = format!(
        "{}/verify-email?token=pqc_",
        pqauth_testkit::fixtures::BASE_URL
    );
    assert!(message.link.starts_with(&page), "{}", message.link);
    let hour = core::time::Duration::from_secs(3600);
    assert_eq!(
        message.expires_at.unix_micros(),
        i64::try_from((pqauth_testkit::fixtures::START + hour).as_micros()).unwrap()
    );
}

#[test]
fn crd_4_sign_up_sets_the_challenge_cookie_that_binds_the_browser() {
    let world = World::new();
    let mut browser = Browser::default();
    browser.post(&world, SIGN_UP, r#"{"email":"ada@example.com"}"#);
    let binding = browser.cookie("__Host-pqauth.challenge").unwrap();
    assert!(binding.starts_with("pqc_"));
}

#[test]
fn crd_4_crd_1_a_sign_up_with_the_body_transport_sets_no_cookie_and_gives_the_same_response() {
    // A native client sends no `Origin` and no fetch metadata (API-5).
    let native = |world: &World| {
        let body = r#"{"email":"user1@example.com","token_transport":"body"}"#;
        let request = http::Request::builder()
            .method(http::Method::POST)
            .uri(SIGN_UP)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(pqauth_http::Buffered::from(body.as_bytes().to_vec()))
            .unwrap();
        world.send(request)
    };
    let new = World::new();
    let registered = World::new();
    registered.user(1);
    let first = native(&new);
    let second = native(&registered);
    assert_eq!(first.status(), 202, "{}", world::text(&first));
    assert!(first.headers().get(http::header::SET_COOKIE).is_none());
    assert_eq!(json(&first), json!({"status": "verification_required"}));
    // QA-4: the two responses are the same byte for byte: status, headers and body.
    assert_eq!(wire(&first), wire(&second));
}

#[test]
fn arc_13_sign_up_in_the_closed_mode_gives_the_same_202_and_sends_no_message() {
    let world = World::with(
        |config| config,
        |builder| builder.sign_up_mode(pqauth_core::users::SignUpMode::Closed),
    );
    let response = Browser::default().post(&world, SIGN_UP, r#"{"email":"ada@example.com"}"#);
    assert_eq!(response.status(), 202);
    assert_eq!(json(&response), json!({"status": "verification_required"}));
    assert_eq!(world.messages(), []);
}

#[test]
fn crd_1_sign_up_with_a_text_that_is_not_an_address_gives_validation_failed() {
    let world = World::new();
    let response = Browser::default().post(&world, SIGN_UP, r#"{"email":"ada"}"#);
    assert_eq!(
        world::problem(&response),
        (422, String::from("validation_failed"))
    );
    assert_eq!(world.messages(), []);
}

#[test]
fn crd_1_sign_up_with_two_at_signs_or_a_space_gives_validation_failed() {
    let world = World::new();
    for email in ["a@b@c", "ada lovelace@example.com"] {
        let body = serde_json::json!({ "email": email }).to_string();
        let response = Browser::default().post(&world, SIGN_UP, &body);
        assert_eq!(
            world::problem(&response),
            (422, String::from("validation_failed")),
            "{email}"
        );
    }
    assert_eq!(world.messages(), []);
}

/// A store in which each replacement of a pending sign-up loses a race: the batch gives
/// `Constraint` and writes no row, as a database does when a concurrent request wrote first.
struct LosesTheRace(pqauth_testkit::MemoryStore);

impl CredentialStore for LosesTheRace {
    fn cancel_email_change(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        self.0.cancel_email_change(user, now)
    }

    fn find_newest_pending_sign_up<'a>(
        &'a self,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<Option<(Challenge, PendingSignUp)>, StoreError>> {
        self.0.find_newest_pending_sign_up(email)
    }

    fn find_user_by_email<'a>(
        &'a self,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<Option<User>, StoreError>> {
        self.0.find_user_by_email(email)
    }

    fn find_deleted_user_by_email<'a>(
        &'a self,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<Option<UserId>, StoreError>> {
        self.0.find_deleted_user_by_email(email)
    }

    fn create_pending_sign_up<'a>(
        &'a self,
        challenge: &'a Challenge,
        pending: &'a PendingSignUp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.0.create_pending_sign_up(challenge, pending)
    }

    fn replace_pending_sign_up<'a>(
        &'a self,
        _challenge: &'a Challenge,
        _pending: &'a PendingSignUp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async { Err(StoreError::Constraint) })
    }

    fn renew_pending_sign_up<'a>(
        &'a self,
        earlier: ChallengeId,
        challenge: &'a Challenge,
        pending: &'a PendingSignUp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        self.0.renew_pending_sign_up(earlier, challenge, pending)
    }

    fn find_pending_sign_up<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<(Challenge, PendingSignUp)>, StoreError>> {
        self.0.find_pending_sign_up(digest)
    }

    fn expire_pending_sign_ups<'a>(
        &'a self,
        email: &'a Email,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.0.expire_pending_sign_ups(email, now)
    }

    fn create_user_with_password<'a>(
        &'a self,
        user: &'a User,
        password: &'a StoredPassword,
        created_at: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.0.create_user_with_password(user, password, created_at)
    }

    fn find_password(
        &self,
        user: UserId,
    ) -> BoxFuture<'_, Result<Option<StoredPassword>, StoreError>> {
        self.0.find_password(user)
    }

    fn create_password<'a>(
        &'a self,
        user: UserId,
        password: &'a StoredPassword,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.0.create_password(user, password)
    }

    fn require_password_reset(
        &self,
        user: UserId,
        at: Timestamp,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        self.0.require_password_reset(user, at)
    }

    fn rehash_password<'a>(
        &'a self,
        user: UserId,
        old: &'a pqauth_crypto::password::PasswordHash,
        new: &'a StoredPassword,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        self.0.rehash_password(user, old, new)
    }

    fn find_user_challenge<'a>(
        &'a self,
        digest: &'a TokenDigest,
        purpose: pqauth_core::challenge::ChallengePurpose,
    ) -> BoxFuture<'a, Result<Option<Challenge>, StoreError>> {
        self.0.find_user_challenge(digest, purpose)
    }

    fn mark_email_verified(
        &self,
        user: UserId,
        at: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        self.0.mark_email_verified(user, at)
    }

    fn replace_password<'a>(
        &'a self,
        user: UserId,
        new: &'a StoredPassword,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        self.0.replace_password(user, new)
    }

    fn replace_unchanged_password<'a>(
        &'a self,
        user: UserId,
        old: &'a pqauth_crypto::password::PasswordHash,
        new: &'a StoredPassword,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        self.0.replace_unchanged_password(user, old, new)
    }

    fn complete_password_reset<'a>(
        &'a self,
        challenge: pqauth_types::ChallengeId,
        user: UserId,
        password: &'a StoredPassword,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Option<pqauth_credentials::store::CompletedReset>, StoreError>> {
        self.0
            .complete_password_reset(challenge, user, password, now)
    }

    fn count_passwords_with_pepper_version(
        &self,
        version: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        self.0.count_passwords_with_pepper_version(version)
    }

    fn complete_password_change<'a>(
        &'a self,
        user: UserId,
        old: &'a pqauth_crypto::password::PasswordHash,
        new: &'a StoredPassword,
        keep: Option<pqauth_types::SessionId>,
    ) -> BoxFuture<'a, Result<Option<Vec<pqauth_types::SessionId>>, StoreError>> {
        self.0.complete_password_change(user, old, new, keep)
    }

    fn complete_first_password<'a>(
        &'a self,
        user: UserId,
        password: &'a StoredPassword,
        keep: Option<pqauth_types::SessionId>,
    ) -> BoxFuture<'a, Result<Vec<pqauth_types::SessionId>, StoreError>> {
        self.0.complete_first_password(user, password, keep)
    }

    fn replace_user_challenge<'a>(
        &'a self,
        challenge: &'a Challenge,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.0.replace_user_challenge(challenge)
    }

    fn end_reset_links(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        self.0.end_reset_links(user, now)
    }

    fn renew_verification_link<'a>(
        &'a self,
        challenge: &'a Challenge,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        self.0.renew_verification_link(challenge, email)
    }

    fn create_email_change<'a>(
        &'a self,
        pending: &'a pqauth_credentials::store::PendingEmailChange,
        verify: &'a Challenge,
        approve: Option<&'a Challenge>,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.0.create_email_change(pending, verify, approve)
    }

    fn find_email_change<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<
        'a,
        Result<Option<(Challenge, pqauth_credentials::store::PendingEmailChange)>, StoreError>,
    > {
        self.0.find_email_change(digest)
    }

    fn answer_email_change(
        &self,
        user: UserId,
        challenge: pqauth_types::ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<pqauth_credentials::store::EmailChangeStep, StoreError>> {
        self.0.answer_email_change(user, challenge, now)
    }
}

#[test]
fn crd_1_the_loser_of_a_sign_up_race_gives_the_same_response_and_does_the_same_work() {
    let winner = World::new();
    let loser = World::with_store(LosesTheRace);
    let body = r#"{"email":"ada@example.com","name":"Ada"}"#;
    let first = Browser::default().post(&winner, SIGN_UP, body);
    let second = Browser::default().post(&loser, SIGN_UP, body);
    assert_eq!(first.status(), 202);
    // QA-4: the two responses are the same byte for byte: status, headers and body.
    assert_eq!(wire(&first), wire(&second));
    assert_eq!(winner.messages(), loser.messages());
}

const HOUR: core::time::Duration = core::time::Duration::from_secs(3600);

/// A world in which the limit for each recipient is `max` messages in one hour.
fn with_recipient_limit(max: u64) -> World {
    World::with(
        |config| config,
        |builder| {
            builder.rate_limits(pqauth_core::limits::RateLimits {
                recipient: pqauth_core::limits::Limit::new(max, HOUR),
                ..pqauth_core::limits::RateLimits::default()
            })
        },
    )
}

/// Sends a sign-up for `email` from a new browser, one minute after the last request.
/// Thus the limit of the send class (3 in each minute) does not stop the request.
fn later_sign_up(world: &World, email: &str) -> (Browser, http::Response<pqauth_http::Buffered>) {
    world
        .ports
        .clock
        .advance(core::time::Duration::from_secs(61));
    let mut browser = Browser::default();
    let body = serde_json::json!({ "email": email }).to_string();
    let response = browser.post(world, SIGN_UP, &body);
    assert_eq!(response.status(), 202);
    (browser, response)
}

#[test]
fn crd_1_over_the_recipient_limit_sign_up_sends_no_message_and_gives_the_same_response() {
    let limited = World::new();
    let open = with_recipient_limit(10);
    let mut responses = Vec::new();
    for world in [&limited, &open] {
        for _ in 0..3 {
            later_sign_up(world, "ada@example.com");
        }
        responses.push(later_sign_up(world, "ada@example.com").1);
    }
    assert_eq!(limited.messages().len(), 3);
    assert_eq!(open.messages().len(), 4);
    // QA-4: the two responses are the same byte for byte: status, headers and body.
    assert_eq!(wire(&responses[0]), wire(&responses[1]));
}

#[test]
fn crd_1_over_the_recipient_limit_the_earlier_link_stays_valid() {
    let world = World::new();
    later_sign_up(&world, "ada@example.com");
    later_sign_up(&world, "ada@example.com");
    let (mut browser, _) = later_sign_up(&world, "ada@example.com");
    let token = world.verify_token();
    later_sign_up(&world, "ada@example.com");
    assert_eq!(world.messages().len(), 3);
    let body = serde_json::json!({"token": token, "password": "correct horse battery staple"});
    let response = browser.post(&world, "/v1/email/verify", &body.to_string());
    assert_eq!(response.status(), 200, "{}", world::text(&response));
    assert!(browser.cookie("__Host-pqauth.session").is_some());
}

#[test]
fn crd_1_after_the_window_of_the_recipient_limit_sign_up_sends_a_message_again() {
    let world = World::new();
    for _ in 0..4 {
        later_sign_up(&world, "ada@example.com");
    }
    assert_eq!(world.messages().len(), 3);
    world.ports.clock.advance(HOUR);
    later_sign_up(&world, "ada@example.com");
    assert_eq!(world.messages().len(), 4);
}

#[test]
fn crd_1_the_recipient_limit_counts_the_normalized_address() {
    let world = World::new();
    for email in [
        "ada@example.com",
        "ADA@example.com",
        "Ada@Example.COM",
        "ada@EXAMPLE.com",
    ] {
        later_sign_up(&world, email);
    }
    assert_eq!(world.messages().len(), 3);
}

#[test]
fn crd_1_a_registered_address_gets_the_same_recipient_limit() {
    let world = World::new();
    world.user(1);
    for _ in 0..4 {
        later_sign_up(&world, "user1@example.com");
    }
    let messages = world.messages();
    assert_eq!(messages.len(), 3);
    assert!(
        messages
            .iter()
            .all(|message| matches!(message, OutboundEmail::AccountExists(_)))
    );
}

#[test]
fn crd_1_the_recipient_limit_of_one_address_does_not_affect_a_different_address() {
    let world = World::new();
    for _ in 0..4 {
        later_sign_up(&world, "ada@example.com");
    }
    later_sign_up(&world, "bob@example.com");
    let messages = world.messages();
    assert_eq!(messages.len(), 4);
    let Some(OutboundEmail::VerifyEmail(last)) = messages.last() else {
        panic!("{messages:?}");
    };
    assert_eq!(last.to, Email::new("bob@example.com"));
}

#[test]
fn arc_7_sign_up_uses_the_configured_recipient_limit() {
    let world = with_recipient_limit(1);
    later_sign_up(&world, "ada@example.com");
    later_sign_up(&world, "ada@example.com");
    assert_eq!(world.messages().len(), 1);
}

#[test]
fn crd_1_a_sign_up_for_the_address_of_a_deleted_account_sends_no_message_and_emits_an_event() {
    use pqauth_core::events::{EventKind, Outcome};
    let sink = pqauth_testkit::MemoryEventSink::new();
    let world = World::with(|config| config, {
        let sink = sink.clone();
        move |builder| builder.event_sink(sink)
    });
    let user = world.user(1);
    world.ports.store.soft_delete_user(user);
    let fresh = World::new();
    let body = r#"{"email":"User1@example.com"}"#;
    let response = Browser::default().post(&world, SIGN_UP, body);
    let other = Browser::default().post(&fresh, SIGN_UP, body);
    assert_eq!(response.status(), 202);
    assert_eq!(world::text(&response), world::text(&other));
    assert_eq!(world.messages(), []);
    let events: Vec<_> = sink
        .events()
        .into_iter()
        .filter(|event| event.kind == EventKind::SignUpForDeletedAccount)
        .collect();
    let [event] = events.as_slice() else {
        panic!("the sink does not have one sign_up_for_deleted_account event: {events:?}");
    };
    assert_eq!(
        (event.subject.clone(), event.outcome),
        (Some(user.into()), Outcome::Failure)
    );
}
