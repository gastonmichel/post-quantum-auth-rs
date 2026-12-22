//! The scenarios of the password reset (CRD-5, SES-6, SES-11, ADP-20).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use http::Response;
use pqauth_core::challenge::ChallengePurpose;
use pqauth_core::mail::{OutboundEmail, PasswordChangeCause};
use pqauth_core::ports::{BoxFuture, Counted, KeyValue, KvError};
use pqauth_core::user::UserStore as _;
use pqauth_http::Buffered;
use pqauth_testkit::{FakeClock, MemoryKeyValue, MemoryStore, fixtures, now_or_never};
use pqauth_types::{Email, Timestamp};
use world::{Browser, Hooked, World, breach_check_down, declared, json, problem};

const REQUEST: &str = "/v1/password/reset-request";
const CHECK: &str = "/v1/password/reset-check";
const RESET: &str = "/v1/password/reset";
const SIGN_IN: &str = "/v1/sign-in/password";
const SESSION: &str = "__Host-pqauth.session";
const DEVICE: &str = "__Host-pqauth.device";
const GOOD: &str = "correct horse battery staple";
const NEW: &str = "a new and long enough password";

fn email(address: &str) -> String {
    serde_json::json!({"email": address}).to_string()
}

fn token_body(token: &str) -> String {
    serde_json::json!({"token": token}).to_string()
}

fn reset_body(token: &str, password: &str) -> String {
    serde_json::json!({"token": token, "password": password}).to_string()
}

fn sign_in_body(password: &str) -> String {
    serde_json::json!({"email": "user1@example.com", "password": password}).to_string()
}

/// The status, the headers without the request identifier, and the body of a response.
fn wire(response: &Response<Buffered>) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let headers = response
        .headers()
        .iter()
        .filter(|(name, _)| name.as_str() != "x-request-id")
        .map(|(name, value)| (name.to_string(), value.to_str().unwrap().to_owned()))
        .collect();
    (
        response.status().as_u16(),
        headers,
        response.body().bytes().to_vec(),
    )
}

/// Asks for a reset of the address of the user 1, and gives the token of the link.
fn reset_token(world: &World) -> String {
    let response = Browser::default().post(world, REQUEST, &email("user1@example.com"));
    assert_eq!(response.status(), 202);
    let messages = world.messages();
    let Some(OutboundEmail::PasswordReset(message)) = messages.last() else {
        panic!("the outbox has no PasswordReset message: {messages:?}");
    };
    assert!(
        message
            .link
            .starts_with("https://app.example/reset-password?token=pqc_"),
        "{}",
        message.link
    );
    message.link.split_once("token=").unwrap().1.to_owned()
}

#[test]
fn crd_5_reset_request_gives_the_same_202_for_each_address() {
    let world = World::new();
    world.password_user(1, GOOD);
    let known = Browser::default().post(&world, REQUEST, &email("user1@example.com"));
    let unknown = Browser::default().post(&world, REQUEST, &email("nobody@example.com"));
    assert_eq!(known.status(), 202, "{}", world::text(&known));
    assert_eq!(wire(&known), wire(&unknown));
    let messages = world.messages();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].type_name(), "PasswordReset");
}

#[test]
fn crd_5_reset_request_does_the_work_after_the_response() {
    let world = World::new();
    world.password_user(1, GOOD);
    let response = Browser::default().post(&world, REQUEST, &email("user1@example.com"));
    assert_eq!(response.status(), 202);
    assert_eq!(world.ports.store.challenges().len(), 0);
    world.messages();
    assert_eq!(world.ports.store.challenges().len(), 1);
}

#[test]
fn crd_5_reset_request_sends_no_link_to_an_account_with_no_password() {
    let world = World::new();
    world.user(1);
    let response = Browser::default().post(&world, REQUEST, &email("user1@example.com"));
    assert_eq!(response.status(), 202);
    let messages = world.messages();
    assert!(
        !messages
            .iter()
            .any(|message| matches!(message, OutboundEmail::PasswordReset(_))),
        "{messages:?}"
    );
}

#[test]
fn crd_5_an_account_with_no_password_gets_the_sign_in_link_and_no_challenge() {
    let world = World::new();
    world.user(1);
    let response = Browser::default().post(&world, REQUEST, &email("user1@example.com"));
    assert_eq!(response.status(), 202);
    let messages = world.messages();
    let [OutboundEmail::PasswordResetUnavailable(message)] = messages.as_slice() else {
        panic!("the outbox has no PasswordResetUnavailable message: {messages:?}");
    };
    assert_eq!(message.to, Email::new("user1@example.com"));
    assert_eq!(message.link, "https://app.example/sign-in");
    assert_eq!(message.display_name.as_deref(), Some("User 1"));
    assert_eq!(world.ports.store.challenges().len(), 0);
}

const HOUR: Duration = Duration::from_secs(3600);

#[test]
fn crd_5_the_recipient_limit_stops_a_second_message_for_each_kind_of_account() {
    let world = World::with(
        |config| config,
        |builder| {
            builder.rate_limits(pqauth_core::limits::RateLimits {
                recipient: pqauth_core::limits::Limit::new(1, HOUR),
                ..pqauth_core::limits::RateLimits::default()
            })
        },
    );
    world.user(1);
    world.password_user(2, GOOD);
    for address in ["user1@example.com", "user2@example.com"] {
        for _ in 0..2 {
            // The limit of the send class (3 in each minute) does not stop the request.
            world.ports.clock.advance(Duration::from_secs(61));
            let response = Browser::default().post(&world, REQUEST, &email(address));
            assert_eq!(response.status(), 202);
        }
    }
    let names: Vec<&str> = world
        .messages()
        .iter()
        .map(OutboundEmail::type_name)
        .collect();
    assert_eq!(names, ["PasswordResetUnavailable", "PasswordReset"]);
    assert_eq!(world.ports.store.challenges().len(), 1);
}

#[test]
fn crd_5_the_reply_is_the_same_for_an_unknown_address_a_password_and_no_password() {
    let world = World::new();
    world.user(1);
    world.password_user(2, GOOD);
    let replies: Vec<_> = [
        "nobody@example.com",
        "user1@example.com",
        "user2@example.com",
    ]
    .into_iter()
    .map(|address| wire(&Browser::default().post(&world, REQUEST, &email(address))))
    .collect();
    assert_eq!(replies[0].0, 202);
    assert_eq!(replies[0].2, b"{}");
    assert_eq!(replies[0], replies[1]);
    assert_eq!(replies[0], replies[2]);
    assert_eq!(world.messages().len(), 2);
}

#[test]
fn crd_5_reset_check_does_not_close_the_token_and_shows_the_expiry() {
    let world = World::new();
    world.password_user(1, GOOD);
    let token = reset_token(&world);
    for _ in 0..2 {
        let response = Browser::default().post(&world, CHECK, &token_body(&token));
        assert_eq!(response.status(), 200, "{}", world::text(&response));
        assert_eq!(json(&response)["status"], "valid");
    }
    world.ports.clock.advance(Duration::from_mins(30));
    let response = Browser::default().post(&world, CHECK, &token_body(&token));
    assert_eq!(problem(&response), (410, String::from("challenge_expired")));
    let response = Browser::default().post(&world, CHECK, &token_body("pqc_unknown"));
    assert_eq!(problem(&response), (401, String::from("invalid_token")));
}

#[test]
fn crd_5_a_reset_revokes_each_session_and_device_and_the_browser_becomes_known() {
    let world = World::new();
    let user = world.password_user(1, GOOD);
    let mut old = world.known_browser(user, 1);
    let response = old.post(&world, SIGN_IN, &sign_in_body(GOOD));
    assert_eq!(json(&response)["status"], "complete");
    assert_eq!(world.ports.store.session_count(user), 1);
    let token = reset_token(&world);
    let mut browser = Browser::default();
    let response = browser.post(&world, RESET, &reset_body(&token, NEW));
    assert_eq!(response.status(), 204, "{}", world::text(&response));
    assert!(browser.cookie(SESSION).is_none());
    assert!(browser.cookie(DEVICE).is_some());
    assert_eq!(world.ports.store.session_count(user), 0);
    assert_eq!(world.ports.store.devices(user).len(), 1);
    let messages = world.messages();
    let Some(OutboundEmail::PasswordChanged(message)) = messages.last() else {
        panic!("the outbox has no PasswordChanged message: {messages:?}");
    };
    assert_eq!(message.cause, PasswordChangeCause::Reset);
    // CRD-5: the browser of the reset is known. The next sign-in needs no confirmation.
    let response = browser.post(&world, SIGN_IN, &sign_in_body(NEW));
    assert_eq!(
        json(&response)["status"],
        "complete",
        "{}",
        world::text(&response)
    );
    let response = old.post(&world, SIGN_IN, &sign_in_body(NEW));
    assert_eq!(json(&response)["status"], "challenge_required");
    let response = browser.post(&world, SIGN_IN, &sign_in_body(GOOD));
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
}

#[test]
fn crd_5_a_reset_token_works_one_time() {
    let world = World::new();
    world.password_user(1, GOOD);
    let token = reset_token(&world);
    let response = Browser::default().post(&world, RESET, &reset_body(&token, NEW));
    assert_eq!(response.status(), 204);
    let response = Browser::default().post(&world, RESET, &reset_body(&token, NEW));
    assert_eq!(
        problem(&response),
        (410, String::from("challenge_consumed"))
    );
    let response = Browser::default().post(&world, CHECK, &token_body(&token));
    assert_eq!(
        problem(&response),
        (410, String::from("challenge_consumed"))
    );
}

#[test]
fn crd_5_a_password_that_the_policy_rejects_keeps_the_reset_token_valid() {
    let world = World::new();
    world.password_user(1, GOOD);
    let token = reset_token(&world);
    let response = Browser::default().post(&world, RESET, &reset_body(&token, "too short"));
    assert_eq!(problem(&response), (422, String::from("validation_failed")));
    assert_eq!(json(&response)["errors"][0]["code"], "too_short");
    let response = Browser::default().post(&world, RESET, &reset_body(&token, NEW));
    assert_eq!(response.status(), 204);
}

#[test]
fn crd_5_the_forced_reset_link_ends_the_mark_of_a_deny() {
    let world = World::new();
    let user = world.password_user(1, GOOD);
    let mut attacker = Browser::default();
    attacker.post(&world, SIGN_IN, &sign_in_body(GOOD));
    let messages = world.messages();
    let Some(OutboundEmail::DeviceConfirmation(message)) = messages.last() else {
        panic!("the outbox has no DeviceConfirmation message");
    };
    let query = message.link.split_once('?').unwrap().1;
    let challenge = query
        .split('&')
        .next()
        .unwrap()
        .strip_prefix("challenge=")
        .unwrap();
    let link_token = query.split_once("&token=").unwrap().1;
    let path = format!("/v1/challenges/{challenge}/deny");
    let response = Browser::default().post(&world, &path, &token_body(link_token));
    assert_eq!(response.status(), 204);
    let messages = world.messages();
    let Some(OutboundEmail::ForcedPasswordReset(message)) = messages.last() else {
        panic!("the outbox has no ForcedPasswordReset message");
    };
    let token = message.link.split_once("token=").unwrap().1.to_owned();
    let mut browser = Browser::default();
    let response = browser.post(&world, RESET, &reset_body(&token, NEW));
    assert_eq!(response.status(), 204, "{}", world::text(&response));
    let response = browser.post(&world, SIGN_IN, &sign_in_body(NEW));
    assert_eq!(
        json(&response)["status"],
        "complete",
        "{}",
        world::text(&response)
    );
    assert_eq!(world.ports.store.devices(user).len(), 1);
}

#[test]
fn crd_5_a_reset_ends_each_pending_sign_in() {
    let world = World::new();
    let user = world.password_user(1, GOOD);
    // A sign-in with the old password waits for its device confirmation.
    let mut pending = Browser::default();
    let response = pending.post(&world, SIGN_IN, &sign_in_body(GOOD));
    assert_eq!(json(&response)["status"], "challenge_required");
    let (challenge, link_token) = world::confirmation_link(&world);
    let token = reset_token(&world);
    let mut browser = Browser::default();
    let response = browser.post(&world, RESET, &reset_body(&token, NEW));
    assert_eq!(response.status(), 204, "{}", world::text(&response));
    let response = world::confirm_device(&world, &mut pending, &challenge, &link_token);
    assert_eq!(
        problem(&response),
        (410, String::from("challenge_consumed")),
        "{}",
        world::text(&response)
    );
    assert!(pending.cookie(SESSION).is_none());
    assert_eq!(world.ports.store.session_count(user), 0);
    // A sign-in that starts after the reset still works.
    let response = browser.post(&world, SIGN_IN, &sign_in_body(NEW));
    assert_eq!(json(&response)["status"], "complete");
}

#[test]
fn crd_5_a_reset_that_fails_keeps_the_link_valid() {
    let switch = Arc::new(AtomicBool::new(true));
    let world = World::with_store({
        let switch = Arc::clone(&switch);
        |memory| Hooked::failing(memory, switch)
    });
    let user = world.password_user(1, GOOD);
    world.session_browser(user, 1);
    let token = reset_token(&world);
    // The database stops during the reset.
    let response = Browser::default().post(&world, RESET, &reset_body(&token, NEW));
    assert_eq!(response.status(), 500, "{}", world::text(&response));
    assert_eq!(world.ports.store.session_count(user), 1);
    let response = Browser::default().post(&world, CHECK, &token_body(&token));
    assert_eq!(response.status(), 200, "{}", world::text(&response));
    // The database operates again, and the same link completes the reset.
    switch.store(false, Ordering::SeqCst);
    let response = Browser::default().post(&world, RESET, &reset_body(&token, NEW));
    assert_eq!(response.status(), 204, "{}", world::text(&response));
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn crd_7_a_reset_gives_the_declared_503_when_the_breach_check_fails() {
    let world = breach_check_down();
    world.password_user(1, GOOD);
    let token = reset_token(&world);
    let response = Browser::default().post(&world, RESET, &reset_body(&token, NEW));
    assert_eq!(problem(&response), (503, String::from("unavailable")));
    assert!(declared(&world, RESET).contains(&"unavailable"));
}

/// Writes one more open reset link of `user` directly in the store, and gives its token.
fn extra_reset_link(world: &World, user: pqauth_types::UserId) -> String {
    use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore as _};
    use pqauth_crypto::token::{self, TokenKind};
    let link = token::generate(
        TokenKind::OneTime,
        &pqauth_testkit::FakeEntropy::with_seed(77),
    )
    .unwrap();
    let now = world.now();
    let challenge = Challenge {
        id: pqauth_types::ChallengeId::new(now, [77; 10]).unwrap(),
        purpose: ChallengePurpose::PasswordReset,
        user_id: Some(user),
        secret_digest: Some(token::digest(&link)),
        attempts: 0,
        max_attempts: 5,
        created_at: now,
        expires_at: pqauth_types::Timestamp::from_unix_micros(now.unix_micros() + 1_800_000_000)
            .unwrap(),
        consumed_at: None,
        denied_after_sign_in: None,
    };
    pqauth_testkit::now_or_never(world.ports.store.create_challenge(&challenge))
        .unwrap()
        .unwrap();
    link.expose_secret().to_owned()
}

/// Asks the check route about `token`, and gives the status and the problem code.
fn check(world: &World, token: &str) -> (u16, String) {
    let response = Browser::default().post(world, CHECK, &token_body(token));
    if response.status() == 200 {
        return (200, String::new());
    }
    problem(&response)
}

#[test]
fn crd_5_a_new_reset_request_ends_the_earlier_reset_link() {
    let world = World::new();
    world.password_user(1, GOOD);
    let first = reset_token(&world);
    let second = reset_token(&world);
    assert_ne!(first, second);
    assert_eq!(
        check(&world, &first),
        (410, String::from("challenge_expired"))
    );
    assert_eq!(check(&world, &second), (200, String::new()));
}

#[test]
fn crd_5_a_completed_reset_ends_each_open_reset_link() {
    let world = World::new();
    let user = world.password_user(1, GOOD);
    let token = reset_token(&world);
    let extra = extra_reset_link(&world, user);
    let response = Browser::default().post(&world, RESET, &reset_body(&token, NEW));
    assert_eq!(response.status(), 204, "{}", world::text(&response));
    assert_eq!(
        check(&world, &extra),
        (410, String::from("challenge_expired"))
    );
}

#[test]
fn crd_5_a_password_change_ends_each_open_reset_link() {
    let world = World::new();
    let user = world.password_user(1, GOOD);
    let token = reset_token(&world);
    let mut browser = world.session_browser(user, 1);
    let body = serde_json::json!({"current_password": GOOD, "new_password": NEW}).to_string();
    let response = browser.post(&world, "/v1/password/change", &body);
    assert_eq!(response.status(), 204, "{}", world::text(&response));
    assert_eq!(
        check(&world, &token),
        (410, String::from("challenge_expired"))
    );
}

#[test]
fn crd_5_a_deny_ends_each_open_reset_link() {
    let world = World::new();
    world.password_user(1, GOOD);
    let token = reset_token(&world);
    Browser::default().post(&world, SIGN_IN, &sign_in_body(GOOD));
    let (challenge, link_token) = world::confirmation_link(&world);
    let path = format!("/v1/challenges/{challenge}/deny");
    let response = Browser::default().post(&world, &path, &token_body(&link_token));
    assert_eq!(response.status(), 204, "{}", world::text(&response));
    assert_eq!(
        check(&world, &token),
        (410, String::from("challenge_expired"))
    );
    let messages = world.messages();
    let Some(OutboundEmail::ForcedPasswordReset(message)) = messages.last() else {
        panic!("the outbox has no ForcedPasswordReset message");
    };
    let forced = message.link.split_once("token=").unwrap().1.to_owned();
    assert_eq!(check(&world, &forced), (200, String::new()));
}

#[test]
fn adp_20_the_reset_message_has_the_locale_and_the_request_data_of_the_caller() {
    let world = World::new();
    world.password_user(1, GOOD);
    let caller = pqauth_core::Caller {
        client_address: Some(world::CLIENT.parse().unwrap()),
        user_agent: Some(String::from("Test Agent/1.0")),
        locale: Some(String::from("fr-FR")),
        ..pqauth_core::Caller::default()
    };
    let cx = pqauth_core::Cx::new(&world.auth, caller);
    let store: Arc<dyn pqauth_credentials::store::CredentialStore> =
        Arc::new(world.ports.store.clone());
    let input = pqauth_credentials::reset::RequestResetInput {
        email: String::from("user1@example.com"),
    };
    let config = pqauth_credentials::CredentialsConfig::default();
    pqauth_credentials::reset::request_reset(&cx, &config, &store, &input).unwrap();
    let messages = world.messages();
    let [OutboundEmail::PasswordReset(message)] = messages.as_slice() else {
        panic!("the outbox does not have one PasswordReset message: {messages:?}");
    };
    assert_eq!(message.locale.as_deref(), Some("fr-FR"));
    assert_eq!(
        message.request,
        pqauth_core::mail::RequestData {
            client_address: Some(world::CLIENT.parse().unwrap()),
            user_agent: Some(String::from("Test Agent/1.0")),
        }
    );
}

/// The action that [`Waiting`] runs during the breach check.
type Action = Arc<std::sync::Mutex<Option<Box<dyn Fn() + Send + Sync>>>>;

/// A breach checker that runs an action during the check, as a slow checker lets the clock
/// move on. It finds no password.
struct Waiting(Action);

impl pqauth_core::breach::BreachChecker for Waiting {
    fn is_breached<'a>(
        &'a self,
        _password: &'a pqauth_types::Secret<String>,
    ) -> pqauth_core::ports::BoxFuture<'a, Result<bool, pqauth_core::breach::BreachCheckError>>
    {
        if let Some(action) = self.0.lock().unwrap().as_ref() {
            action();
        }
        Box::pin(async { Ok(false) })
    }
}

#[test]
fn crd_5_a_reset_link_that_expires_during_the_breach_check_gives_challenge_expired() {
    let action: Action = Arc::new(std::sync::Mutex::new(None));
    let slot = Arc::clone(&action);
    let world = World::with(
        |config| config,
        move |builder| builder.breach_checker(Waiting(slot)),
    );
    let user = world.password_user(1, GOOD);
    let token = reset_token(&world);
    let clock = world.ports.clock.clone();
    *action.lock().unwrap() = Some(Box::new(move || {
        clock.advance(Duration::from_hours(2));
    }));
    let response = Browser::default().post(&world, RESET, &reset_body(&token, NEW));
    assert_eq!(problem(&response), (410, String::from("challenge_expired")));
    let mut known = world.known_browser(user, 1);
    let response = known.post(&world, SIGN_IN, &sign_in_body(GOOD));
    assert_eq!(json(&response)["status"], "complete");
}

/// The link goes to the address that the server read. After a change of the address, the old
/// mailbox must not set the password of the account (ADM-4).
#[test]
fn crd_5_a_change_of_the_address_during_a_reset_request_sends_no_link() {
    for delete in [false, true] {
        let world = World::with_store(move |store| {
            Hooked::new(store, move |store, user| {
                let at = Timestamp::from_unix_micros(1).unwrap();
                if delete {
                    let _ = now_or_never(store.delete_user(user, at)).unwrap();
                } else {
                    let email = Email::new("new@example.com");
                    let _ = now_or_never(store.set_user_email(user, &email, at)).unwrap();
                }
            })
        });
        world.password_user(1, GOOD);
        let response = Browser::default().post(&world, REQUEST, &email("user1@example.com"));
        assert_eq!(response.status(), 202);
        assert_eq!(json(&response), serde_json::json!({}));
        assert_eq!(world.messages(), [], "{delete}");
        let now = world.now();
        let mut open = world.ports.store.challenges();
        open.retain(|row| row.purpose == ChallengePurpose::PasswordReset && row.expires_at > now);
        assert_eq!(open.len(), 0, "{delete}: {open:?}");
    }
}

/// The change of the user that comes while the recipient limit counts (CRD-5, ADM-4).
type Change = Box<dyn FnOnce() + Send>;

/// A key-value store that runs a change one time, during the increment of the recipient
/// limit. Thus the change comes after the read of the user and before the send.
struct RecipientWait {
    inner: MemoryKeyValue,
    change: Arc<Mutex<Option<Change>>>,
}

impl KeyValue for RecipientWait {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, KvError>> {
        self.inner.get(key)
    }

    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        ttl: Duration,
    ) -> BoxFuture<'a, Result<(), KvError>> {
        self.inner.set(key, value, ttl)
    }

    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), KvError>> {
        self.inner.delete(key)
    }

    fn increment<'a>(
        &'a self,
        key: &'a str,
        window: Duration,
    ) -> BoxFuture<'a, Result<Counted, KvError>> {
        if key.starts_with("pqauth:rate:recipient:") {
            let change = self.change.lock().unwrap().take();
            if let Some(change) = change {
                change();
            }
        }
        self.inner.increment(key, window)
    }
}

/// Asks for a reset for the user 1, who has no password. During the wait for the recipient
/// limit, `change` changes the row of the user. Gives the outbox.
fn reset_with_no_password_while(
    change: impl FnOnce(&MemoryStore, pqauth_types::UserId) + Send + 'static,
) -> Vec<OutboundEmail> {
    let slot: Arc<Mutex<Option<Change>>> = Arc::default();
    let wait = RecipientWait {
        inner: MemoryKeyValue::new(Arc::new(FakeClock::new(fixtures::START))),
        change: Arc::clone(&slot),
    };
    let world = World::with(|config| config, |builder| builder.key_value(wait));
    let user = world.user(1);
    let store = world.ports.store.clone();
    *slot.lock().unwrap() = Some(Box::new(move || change(&store, user)));
    let response = Browser::default().post(&world, REQUEST, &email("user1@example.com"));
    assert_eq!(response.status(), 202);
    let messages = world.messages();
    assert!(slot.lock().unwrap().is_none(), "the change did not run");
    messages
}

/// The message goes to the address that the server read. After a change of the address, the
/// old mailbox must get no data of the account (CRD-5, ADM-4).
#[test]
fn crd_5_a_change_of_the_address_during_the_recipient_limit_sends_no_message_to_no_password() {
    let messages = reset_with_no_password_while(|store, user| {
        let at = Timestamp::from_unix_micros(1).unwrap();
        let email = Email::new("new@example.com");
        let _ = now_or_never(store.set_user_email(user, &email, at)).unwrap();
    });
    assert_eq!(messages, []);
}

/// A deleted user gets no message (CRD-5, ADM-4).
#[test]
fn crd_5_a_deletion_during_the_recipient_limit_sends_no_message_to_no_password() {
    let messages = reset_with_no_password_while(|store, user| {
        let at = Timestamp::from_unix_micros(1).unwrap();
        let _ = now_or_never(store.delete_user(user, at)).unwrap();
    });
    assert_eq!(messages, []);
}
