//! The scenarios of device confirmation and of the known devices
//! (SES-10, SES-11, SES-12, API-4, API-7, ADP-20).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;
use std::sync::{Arc, Mutex};

use pqauth_core::contracts::{
    Authenticated, Contracts, CredentialLock, FactorKind, KernelEvent, Listener, PasskeyRevocation,
};
use pqauth_core::device::{DEVICE_COOKIE, DeviceStore as _};
use pqauth_core::devices::{DenySignInInput, deny_sign_in, list_devices, revoke_device};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::hooks::{HookDecision, HookError, Hooks, SignInCompleting};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::operation::{OperationId, Reply, SessionEffect};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::session::{AuthMethod, SessionStore as _, Strength};
use pqauth_core::sign_in::{
    CHALLENGE_COOKIE, SignInOutcome, SignInOutput, VerifyChallengeInput, complete_sign_in,
    sign_in_reply, verify_challenge,
};
use pqauth_core::store::{Committed, StoreError};
use pqauth_core::user::User;
use pqauth_core::{Auth, AuthError, Caller, Cx, ErrorCode, Transport};
use pqauth_testkit::{FakeSpawner, TestPorts, now_or_never};
use pqauth_types::{ChallengeId, Email, Secret, SessionId, UserId};
use world::{EventLog, GOOD_CODE, Listening, TwoFactor, World, caller_with_binding};

const DAY: Duration = Duration::from_hours(24);

/// The state of one browser: its cookies.
#[derive(Default, Clone)]
struct Browser {
    challenge: Option<String>,
    device: Option<String>,
    session: Option<String>,
}

impl Browser {
    fn caller(&self) -> Caller {
        Caller {
            credential: self.session.clone().map(Secret::new),
            challenge_binding: self.challenge.clone().map(Secret::new),
            known_device: self.device.clone().map(Secret::new),
            client_address: Some("192.0.2.7".parse().unwrap()),
            user_agent: Some(String::from(
                "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0",
            )),
            ..Caller::default()
        }
    }

    /// Applies the cookies of a reply, as a browser does.
    fn apply<T>(&mut self, reply: &Reply<T>) {
        for state in &reply.effects.client_state {
            let slot = match state.name {
                CHALLENGE_COOKIE => &mut self.challenge,
                DEVICE_COOKIE => &mut self.device,
                _ => continue,
            };
            slot.clone_from(&state.value);
        }
        match &reply.effects.session {
            SessionEffect::Issue(issued) => {
                self.session = Some(issued.token.expose_secret().to_owned());
            }
            SessionEffect::Clear => self.session = None,
            SessionEffect::Keep => {}
        }
    }
}

fn password(user: UserId) -> Authenticated {
    Authenticated::new(user).method(AuthMethod::Password, Strength::Symmetric)
}

/// Signs in with a password in `browser`, applies the reply, and gives the result.
fn sign_in(world: &World, browser: &mut Browser, user: UserId) -> Result<SignInOutput, AuthError> {
    let cx = world.cx(browser.caller());
    let outcome = world.complete(&cx, password(user))?;
    let reply = sign_in_reply(&cx, outcome).unwrap();
    browser.apply(&reply);
    Ok(reply.body)
}

/// Reads the last confirmation link of the outbox: the challenge and the link token.
fn confirmation_link(world: &World) -> (ChallengeId, String) {
    world.ports.spawner.run_until_idle();
    let messages = world.ports.outbox.messages();
    let Some(OutboundEmail::DeviceConfirmation(message)) = messages.last() else {
        panic!("the outbox has no confirmation message");
    };
    link_parts(&message.link)
}

fn link_parts(link: &str) -> (ChallengeId, String) {
    let query = link.split_once('?').unwrap().1;
    let mut challenge = None;
    let mut token = None;
    for pair in query.split('&') {
        match pair.split_once('=').unwrap() {
            ("challenge", value) => challenge = Some(value.parse().unwrap()),
            ("token", value) => token = Some(value.to_owned()),
            _ => {}
        }
    }
    (challenge.unwrap(), token.unwrap())
}

fn confirm(
    world: &World,
    browser: &mut Browser,
    id: ChallengeId,
    token: &str,
) -> Result<SignInOutput, AuthError> {
    let cx = world.cx(browser.caller());
    let input = VerifyChallengeInput {
        method: FactorKind::DeviceConfirmation,
        token: Some(token.to_owned()),
        trust_device: false,
    };
    let reply =
        now_or_never(verify_challenge(&cx, id, &input, RawInput { body: b"{}" })).unwrap()?;
    browser.apply(&reply);
    Ok(reply.body)
}

/// Signs in on a new browser and confirms it with the link. Gives the browser.
fn known_browser(world: &World, user: UserId) -> Browser {
    let mut browser = Browser::default();
    sign_in(world, &mut browser, user).unwrap();
    let (id, token) = confirmation_link(world);
    confirm(world, &mut browser, id, &token).unwrap();
    browser
}

#[test]
fn ses_10_a_password_on_an_unknown_browser_gives_a_confirmation_challenge_and_no_session() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = Browser::default();
    let body = sign_in(&world, &mut browser, user).unwrap();
    let body = serde_json::to_value(&body).unwrap();
    assert_eq!(body["status"], "challenge_required");
    assert_eq!(
        body["challenge"]["methods"],
        serde_json::json!(["device_confirmation"])
    );
    assert_eq!(world.ports.store.session_count(user), 0);
    assert!(browser.challenge.as_deref().unwrap().starts_with("pqc_"));
    assert!(browser.session.is_none());
}

#[test]
fn adp_20_the_confirmation_message_has_the_link_its_expiry_and_the_request_data() {
    let world = World::new();
    let user = world.user(1);
    sign_in(&world, &mut Browser::default(), user).unwrap();
    assert_eq!(world.ports.outbox.messages(), []);
    world.ports.spawner.run_until_idle();
    let messages = world.ports.outbox.messages();
    let [OutboundEmail::DeviceConfirmation(message)] = messages.as_slice() else {
        panic!("the outbox does not have one confirmation message");
    };
    assert_eq!(message.to.as_str(), "user1@example.com");
    assert_eq!(message.display_name.as_deref(), Some("User 1"));
    assert!(
        message
            .link
            .starts_with("https://app.example/device-confirmation?challenge="),
        "{}",
        message.link
    );
    assert!(message.link.contains("&token=pqc_"));
    assert_eq!(
        message.request.client_address,
        Some("192.0.2.7".parse().unwrap())
    );
    assert_eq!(
        message.request.user_agent.as_deref(),
        Some("Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0")
    );
    assert!(message.expires_at > world.now());
}

#[test]
fn ses_10_the_link_in_the_same_browser_completes_the_sign_in_and_marks_the_browser_as_known() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = Browser::default();
    sign_in(&world, &mut browser, user).unwrap();
    let (id, token) = confirmation_link(&world);
    let body = confirm(&world, &mut browser, id, &token).unwrap();
    assert_eq!(serde_json::to_value(&body).unwrap()["status"], "complete");
    assert!(browser.session.is_some());
    assert!(browser.challenge.is_none());
    let device = browser.device.clone().unwrap();
    assert!(device.starts_with("pqd_"), "{device}");
    let devices = world.ports.store.devices(user);
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].expires_at, world.now_plus(90 * DAY));
}

#[test]
fn ses_10_a_known_browser_signs_in_with_the_password_and_no_link() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = known_browser(&world, user);
    let sent = world.ports.outbox.messages().len();
    world.advance(DAY);
    let body = sign_in(&world, &mut browser, user).unwrap();
    assert_eq!(serde_json::to_value(&body).unwrap()["status"], "complete");
    world.ports.spawner.run_until_idle();
    assert_eq!(world.ports.outbox.messages().len(), sent);
    let devices = world.ports.store.devices(user);
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].last_used_at, world.now());
}

#[test]
fn ses_10_relay_phishing_the_link_fails_in_a_different_browser() {
    let world = World::new();
    let user = world.user(1);
    let mut attacker = Browser::default();
    sign_in(&world, &mut attacker, user).unwrap();
    let (id, token) = confirmation_link(&world);
    let mut victim = Browser::default();
    let error = confirm(&world, &mut victim, id, &token).unwrap_err();
    assert_eq!(error.code(), ErrorCode::WrongBrowser);
    assert!(victim.session.is_none());
    assert_eq!(world.ports.store.session_count(user), 0);
    assert_eq!(world.ports.store.challenge(id).unwrap().attempts, 0);
    assert!(
        world
            .ports
            .store
            .challenge(id)
            .unwrap()
            .consumed_at
            .is_none()
    );
}

#[test]
fn api_7_the_correct_link_token_with_a_wrong_binding_gives_wrong_browser() {
    let world = World::new();
    let user = world.user(1);
    sign_in(&world, &mut Browser::default(), user).unwrap();
    let (id, token) = confirmation_link(&world);
    let mut other = Browser {
        challenge: Some(String::from(
            "pqc_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        )),
        ..Browser::default()
    };
    let error = confirm(&world, &mut other, id, &token).unwrap_err();
    assert_eq!(error.code(), ErrorCode::WrongBrowser);
    assert_eq!(world.ports.store.challenge(id).unwrap().attempts, 0);
}

#[test]
fn api_7_a_wrong_link_token_with_no_binding_gives_not_found() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = Browser::default();
    sign_in(&world, &mut browser, user).unwrap();
    let (id, token) = confirmation_link(&world);
    let wrong = format!("{}A", &token[..token.len() - 1]);
    let wrong = if wrong == token {
        format!("{}B", &token[..token.len() - 1])
    } else {
        wrong
    };
    let error = confirm(&world, &mut Browser::default(), id, &wrong).unwrap_err();
    assert_eq!(error.code(), ErrorCode::NotFound);
    let error = confirm(&world, &mut Browser::default(), id, "pqc_short").unwrap_err();
    assert_eq!(error.code(), ErrorCode::NotFound);
    assert_eq!(world.ports.store.challenge(id).unwrap().attempts, 0);
}

#[test]
fn ses_11_a_wrong_link_token_in_the_correct_browser_counts_an_attempt() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = Browser::default();
    sign_in(&world, &mut browser, user).unwrap();
    let (id, _) = confirmation_link(&world);
    let error = confirm(
        &world,
        &mut browser,
        id,
        "pqc_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    )
    .unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidToken);
    assert_eq!(world.ports.store.challenge(id).unwrap().attempts, 1);
}

#[test]
fn ses_11_token_replay_a_used_link_does_not_sign_in_again() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = Browser::default();
    sign_in(&world, &mut browser, user).unwrap();
    let (id, token) = confirmation_link(&world);
    let mut copy = browser.clone();
    confirm(&world, &mut browser, id, &token).unwrap();
    let error = confirm(&world, &mut copy, id, &token).unwrap_err();
    assert_eq!(error.code(), ErrorCode::ChallengeConsumed);
    assert_eq!(world.ports.store.session_count(user), 1);
}

#[test]
fn ses_10_a_second_factor_comes_after_the_confirmation_on_a_new_browser() {
    let world = World::with(|builder| builder.feature(TwoFactor));
    let user = world.user(1);
    let mut browser = Browser::default();
    sign_in(&world, &mut browser, user).unwrap();
    let (id, token) = confirmation_link(&world);
    let first_binding = browser.challenge.clone();
    let body = confirm(&world, &mut browser, id, &token).unwrap();
    let body = serde_json::to_value(&body).unwrap();
    assert_eq!(body["status"], "challenge_required");
    assert_eq!(body["challenge"]["methods"], serde_json::json!(["totp"]));
    assert_ne!(browser.challenge, first_binding);
    assert!(browser.session.is_none());
    let second: ChallengeId = body["challenge"]["id"].as_str().unwrap().parse().unwrap();
    let cx = world.cx(caller_with_binding(browser.challenge.as_deref().unwrap()));
    let input = VerifyChallengeInput {
        method: FactorKind::Totp,
        token: None,
        trust_device: false,
    };
    let reply = now_or_never(verify_challenge(
        &cx,
        second,
        &input,
        RawInput { body: GOOD_CODE },
    ))
    .unwrap()
    .unwrap();
    browser.apply(&reply);
    assert!(browser.session.is_some());
    assert!(browser.device.is_some());
}

#[test]
fn ses_10_a_device_token_of_another_user_does_not_make_the_browser_known() {
    let world = World::new();
    let ada = world.user(1);
    let bob = world.user(2);
    let mut browser = known_browser(&world, ada);
    let body = sign_in(&world, &mut browser, bob).unwrap();
    assert_eq!(
        serde_json::to_value(&body).unwrap()["status"],
        "challenge_required"
    );
}

#[test]
fn ses_11_a_known_device_expires_90_days_after_its_last_use() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = known_browser(&world, user);
    world.advance(89 * DAY);
    let body = sign_in(&world, &mut browser, user).unwrap();
    assert_eq!(serde_json::to_value(&body).unwrap()["status"], "complete");
    world.advance(90 * DAY);
    let body = sign_in(&world, &mut browser, user).unwrap();
    assert_eq!(
        serde_json::to_value(&body).unwrap()["status"],
        "challenge_required"
    );
}

#[test]
fn ses_11_a_sign_in_on_a_known_browser_sets_the_same_device_cookie_again_for_90_days() {
    let world = World::new();
    let user = world.user(1);
    let browser = known_browser(&world, user);
    let sent = browser.device.clone().unwrap();
    world.advance(30 * DAY);
    let cx = world.cx(browser.caller());
    let outcome = world.complete(&cx, password(user)).unwrap();
    let reply = sign_in_reply(&cx, outcome).unwrap();
    let cookie = reply
        .effects
        .client_state
        .iter()
        .find(|state| state.name == DEVICE_COOKIE)
        .expect("the reply does not set the device cookie again");
    assert_eq!(cookie.value.as_deref(), Some(sent.as_str()));
    assert_eq!(cookie.max_age, 90 * DAY);
    assert_eq!(world.ports.store.devices(user).len(), 1);
}

#[test]
fn api_4_the_known_device_cookie_has_its_name_and_a_life_of_90_days() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = Browser::default();
    sign_in(&world, &mut browser, user).unwrap();
    let (id, token) = confirmation_link(&world);
    let cx = world.cx(browser.caller());
    let input = VerifyChallengeInput {
        method: FactorKind::DeviceConfirmation,
        token: Some(token),
        trust_device: false,
    };
    let reply = now_or_never(verify_challenge(&cx, id, &input, RawInput { body: b"{}" }))
        .unwrap()
        .unwrap();
    let cookie = reply
        .effects
        .client_state
        .iter()
        .find(|state| state.name == DEVICE_COOKIE)
        .unwrap();
    assert_eq!(cookie.name, "__Host-pqauth.device");
    assert_eq!(cookie.max_age, 90 * DAY);
    assert_eq!(
        pqauth_core::session::SESSION_COOKIE,
        "__Host-pqauth.session"
    );
}

#[test]
fn ses_12_social_sign_in_on_an_unknown_browser_needs_no_confirmation() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = Browser::default();
    let cx = world.cx(browser.caller());
    let attempt = Authenticated::new(user).method(AuthMethod::Provider, Strength::Classical);
    let outcome = world.complete(&cx, attempt).unwrap();
    assert!(matches!(outcome, SignInOutcome::Complete(_)));
    browser.apply(&sign_in_reply(&cx, outcome).unwrap());
    assert!(browser.device.is_some());
}

#[test]
fn ses_12_a_password_sign_in_with_bearer_transport_from_an_unknown_device_names_handoff() {
    let world = World::new();
    let user = world.user(1);
    let cx = world.cx(Caller {
        transport: Transport::Body,
        ..Caller::default()
    });
    let error = world.complete(&cx, password(user)).unwrap_err();
    assert_eq!(error.code(), ErrorCode::HandoffRequired);
    assert_eq!(error.code().as_str(), "handoff_required");
    world.ports.spawner.run_until_idle();
    assert_eq!(world.ports.outbox.messages(), []);
}

#[test]
fn ses_12_a_bearer_client_gets_no_device_token() {
    let world = World::new();
    let user = world.user(1);
    let cx = world.cx(Caller {
        transport: Transport::Body,
        ..Caller::default()
    });
    let attempt = Authenticated::new(user).method(AuthMethod::Provider, Strength::Classical);
    let outcome = world.complete(&cx, attempt).unwrap();
    let reply = sign_in_reply(&cx, outcome).unwrap();
    assert_eq!(reply.effects.client_state, []);
    assert_eq!(world.ports.store.devices(user).len(), 0);
}

#[test]
fn ses_11_an_account_with_no_verified_email_cannot_sign_in_on_an_unknown_browser() {
    let world = World::new();
    let user = pqauth_testkit::fixtures::user_id(9);
    world.ports.store.insert_user(User {
        id: user,
        email: Some(Email::new("new@example.com")),
        email_verified_at: None,
        name: None,
    });
    let error = sign_in(&world, &mut Browser::default(), user).unwrap_err();
    assert_eq!(error.code(), ErrorCode::EmailNotVerified);
    world.ports.spawner.run_until_idle();
    assert_eq!(world.ports.outbox.messages(), []);
}

fn deny(world: &World, id: ChallengeId, token: &str) -> Result<Reply<()>, AuthError> {
    let cx = world.cx(Caller::default());
    let input = DenySignInInput {
        token: token.to_owned(),
    };
    now_or_never(deny_sign_in(&cx, id, &input)).unwrap()
}

#[test]
fn ses_11_this_was_not_me_cancels_the_challenge_and_forces_a_password_reset() {
    let log = Arc::new(EventLog::default());
    let listener = Arc::clone(&log);
    let world = World::with(move |builder| builder.feature(Listening(listener)));
    let user = world.user(1);
    let mut kept = known_browser(&world, user);
    let mut attacker = Browser::default();
    sign_in(&world, &mut attacker, user).unwrap();
    let (id, token) = confirmation_link(&world);
    let reply = deny(&world, id, &token).unwrap();
    let cleared = reply
        .effects
        .client_state
        .iter()
        .find(|state| state.name == CHALLENGE_COOKIE)
        .unwrap();
    assert_eq!(cleared.value, None);
    assert!(
        world
            .ports
            .store
            .challenge(id)
            .unwrap()
            .consumed_at
            .is_some()
    );
    assert_eq!(log.events(), [KernelEvent::SignInDenied(user)]);
    world.ports.spawner.run_until_idle();
    let messages = world.ports.outbox.messages();
    let Some(OutboundEmail::ForcedPasswordReset(message)) = messages.last() else {
        panic!("the outbox has no forced reset message");
    };
    assert_eq!(message.to.as_str(), "user1@example.com");
    assert!(
        message
            .link
            .starts_with("https://app.example/reset-password?token=pqc_"),
        "{}",
        message.link
    );
    assert_eq!(message.expires_at, world.now_plus(Duration::from_mins(30)));
    let error = confirm(&world, &mut attacker, id, &token).unwrap_err();
    assert_eq!(error.code(), ErrorCode::ChallengeConsumed);
    assert!(kept.session.is_some());
    let body = sign_in(&world, &mut kept, user).unwrap();
    assert_eq!(serde_json::to_value(&body).unwrap()["status"], "complete");
}

#[test]
fn ses_11_the_forced_reset_ends_each_earlier_reset_link_of_the_user() {
    use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore as _};
    let world = World::new();
    let user = world.user(1);
    // An earlier reset link of the user is open. The kernel writes the forced reset with
    // no help from a credential lock.
    let earlier = Challenge {
        id: ChallengeId::new(world.now(), [77; 10]).unwrap(),
        purpose: ChallengePurpose::PasswordReset,
        user_id: Some(user),
        secret_digest: Some(pqauth_core::store::TokenDigest::from_bytes([77; 32])),
        attempts: 0,
        max_attempts: 5,
        created_at: world.now(),
        expires_at: world.now_plus(Duration::from_mins(30)),
        consumed_at: None,
        denied_after_sign_in: None,
    };
    now_or_never(world.ports.store.create_challenge(&earlier))
        .unwrap()
        .unwrap();
    sign_in(&world, &mut Browser::default(), user).unwrap();
    let (id, token) = confirmation_link(&world);
    deny(&world, id, &token).unwrap();
    let found = world.ports.store.challenge(earlier.id).unwrap();
    assert!(found.expires_at <= world.now(), "{found:?}");
}

#[test]
fn ses_11_this_was_not_me_needs_the_link_token() {
    let world = World::new();
    let user = world.user(1);
    sign_in(&world, &mut Browser::default(), user).unwrap();
    let (id, _) = confirmation_link(&world);
    let sent = world.ports.outbox.messages().len();
    for wrong in ["pqc_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "", "x"] {
        let error = deny(&world, id, wrong).unwrap_err();
        assert_eq!(error.code(), ErrorCode::NotFound);
    }
    assert!(
        world
            .ports
            .store
            .challenge(id)
            .unwrap()
            .consumed_at
            .is_none()
    );
    world.ports.spawner.run_until_idle();
    assert_eq!(world.ports.outbox.messages().len(), sent);
}

#[test]
fn ses_11_users_can_see_and_revoke_their_known_devices() {
    let world = World::new();
    let user = world.user(1);
    let mut first = known_browser(&world, user);
    let second = known_browser(&world, user);
    let cx = world.resolve(second.caller()).unwrap();
    let reply = now_or_never(list_devices(&cx)).unwrap().unwrap();
    let body = serde_json::to_value(&reply.body).unwrap();
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert!(!body.to_string().contains("pqd_"));
    assert_eq!(
        items[0]["label"],
        "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0"
    );
    let current: Vec<&serde_json::Value> = items
        .iter()
        .filter(|item| item["current"] == true)
        .collect();
    assert_eq!(current.len(), 1);
    let other: pqauth_types::DeviceId = items.iter().find(|item| item["current"] == false).unwrap()
        ["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    now_or_never(revoke_device(&cx, other)).unwrap().unwrap();
    assert_eq!(world.ports.store.devices(user).len(), 1);
    let body = sign_in(&world, &mut first, user).unwrap();
    assert_eq!(
        serde_json::to_value(&body).unwrap()["status"],
        "challenge_required"
    );
    let error = now_or_never(revoke_device(&cx, other))
        .unwrap()
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::NotFound);
}

/// A credential lock that keeps each user it locks. It fails the first `fail` calls.
struct RecordingLock {
    fail: Mutex<u32>,
    locked: Mutex<Vec<UserId>>,
    pending_mail: Mutex<Vec<usize>>,
    spawner: FakeSpawner,
}

impl CredentialLock for RecordingLock {
    fn lock<'a>(&'a self, _cx: &'a Cx<'a>, user: UserId) -> BoxFuture<'a, Result<(), AuthError>> {
        self.pending_mail
            .lock()
            .unwrap()
            .push(self.spawner.pending());
        let mut fail = self.fail.lock().unwrap();
        let failed = *fail > 0;
        *fail = fail.saturating_sub(1);
        if !failed {
            self.locked.lock().unwrap().push(user);
        }
        Box::pin(async move {
            if failed {
                Err(AuthError::new(ErrorCode::Unavailable))
            } else {
                Ok(())
            }
        })
    }
}

/// A feature that registers a [`RecordingLock`].
struct Locking(Arc<RecordingLock>);

impl Feature for Locking {
    fn id(&self) -> FeatureId {
        FeatureId::Credentials
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.credential_lock(self.0.clone());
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

fn locking_world(fail: u32) -> (World, Arc<RecordingLock>) {
    let ports = TestPorts::new();
    let lock = Arc::new(RecordingLock {
        fail: Mutex::new(fail),
        locked: Mutex::new(Vec::new()),
        pending_mail: Mutex::new(Vec::new()),
        spawner: ports.spawner.clone(),
    });
    let feature = Locking(Arc::clone(&lock));
    (
        World::with_ports(ports, |builder| builder.feature(feature)),
        lock,
    )
}

#[test]
fn ses_11_a_deny_calls_each_credential_lock_before_it_sends_a_message() {
    let (world, lock) = locking_world(0);
    let user = world.user(1);
    sign_in(&world, &mut Browser::default(), user).unwrap();
    let (id, token) = confirmation_link(&world);
    world.ports.spawner.run_until_idle();
    deny(&world, id, &token).unwrap();
    assert_eq!(lock.locked.lock().unwrap().as_slice(), [user]);
    assert_eq!(lock.pending_mail.lock().unwrap().as_slice(), [0]);
    world.ports.spawner.run_until_idle();
    assert!(matches!(
        world.ports.outbox.messages().last(),
        Some(OutboundEmail::ForcedPasswordReset(_))
    ));
}

#[test]
fn ses_11_a_failed_credential_lock_fails_the_deny_and_sends_no_message() {
    let (world, lock) = locking_world(1);
    let user = world.user(1);
    sign_in(&world, &mut Browser::default(), user).unwrap();
    let (id, token) = confirmation_link(&world);
    world.ports.spawner.run_until_idle();
    let sent = world.ports.outbox.messages().len();
    let error = deny(&world, id, &token).unwrap_err();
    assert_eq!(error.code(), ErrorCode::Unavailable);
    assert_eq!(world.ports.spawner.pending(), 0);
    assert_eq!(world.ports.outbox.messages().len(), sent);
    deny(&world, id, &token).unwrap();
    assert_eq!(lock.locked.lock().unwrap().as_slice(), [user]);
    world.ports.spawner.run_until_idle();
    assert_eq!(world.ports.outbox.messages().len(), sent + 1);
}

#[test]
fn ses_11_an_email_code_sign_in_on_an_unknown_browser_needs_no_confirmation() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = Browser::default();
    let cx = world.cx(browser.caller());
    let attempt = Authenticated::new(user).method(AuthMethod::EmailCode, Strength::Symmetric);
    let outcome = world.complete(&cx, attempt).unwrap();
    assert!(matches!(outcome, SignInOutcome::Complete(_)));
    browser.apply(&sign_in_reply(&cx, outcome).unwrap());
    assert!(browser.device.is_some());
    world.ports.spawner.run_until_idle();
    assert_eq!(world.ports.outbox.messages(), []);
    assert_eq!(world.ports.store.devices(user).len(), 1);
}

#[test]
fn ses_11_a_deny_after_the_sign_in_completed_revokes_all_sessions_and_all_devices() {
    let (world, lock) = locking_world(0);
    let user = world.user(1);
    let kept = known_browser(&world, user);
    assert!(kept.session.is_some());
    let mut attacker = Browser::default();
    sign_in(&world, &mut attacker, user).unwrap();
    let (id, token) = confirmation_link(&world);
    confirm(&world, &mut attacker, id, &token).unwrap();
    assert_eq!(world.ports.store.session_count(user), 2);
    assert_eq!(world.ports.store.devices(user).len(), 2);
    world.ports.spawner.run_until_idle();
    let sent = world.ports.outbox.messages().len();
    deny(&world, id, &token).unwrap();
    assert_eq!(lock.locked.lock().unwrap().as_slice(), [user]);
    assert_eq!(world.ports.store.session_count(user), 0);
    assert!(world.ports.store.devices(user).is_empty());
    world.ports.spawner.run_until_idle();
    let messages = world.ports.outbox.messages();
    assert_eq!(messages.len(), sent + 1);
    assert!(matches!(
        messages.last(),
        Some(OutboundEmail::ForcedPasswordReset(_))
    ));
}

#[test]
fn ses_11_a_second_deny_on_the_same_challenge_sends_no_second_message() {
    let world = World::new();
    let user = world.user(1);
    let mut attacker = Browser::default();
    sign_in(&world, &mut attacker, user).unwrap();
    let (id, token) = confirmation_link(&world);
    confirm(&world, &mut attacker, id, &token).unwrap();
    deny(&world, id, &token).unwrap();
    world.ports.spawner.run_until_idle();
    let sent = world.ports.outbox.messages().len();
    let error = deny(&world, id, &token).unwrap_err();
    assert_eq!(error.code(), ErrorCode::ChallengeExpired);
    world.ports.spawner.run_until_idle();
    assert_eq!(world.ports.outbox.messages().len(), sent);
}

#[test]
fn ses_11_a_deny_with_an_expired_link_does_nothing() {
    let world = World::new();
    let user = world.user(1);
    let mut attacker = Browser::default();
    sign_in(&world, &mut attacker, user).unwrap();
    let (id, token) = confirmation_link(&world);
    confirm(&world, &mut attacker, id, &token).unwrap();
    world.advance(DAY);
    world.ports.spawner.run_until_idle();
    let sent = world.ports.outbox.messages().len();
    let error = deny(&world, id, &token).unwrap_err();
    assert_eq!(error.code(), ErrorCode::ChallengeExpired);
    assert_eq!(world.ports.store.session_count(user), 1);
    world.ports.spawner.run_until_idle();
    assert_eq!(world.ports.outbox.messages().len(), sent);
}

/// A hook that runs the deny of a stored link in `sign_in_completing`, one time.
///
/// Thus the deny runs after the confirmation claimed the challenge, and
/// before the kernel writes the session.
#[derive(Clone, Default)]
struct DenyInHook {
    pending: Arc<Mutex<Option<(Auth, ChallengeId, String)>>>,
    result: Arc<Mutex<Option<Result<(), ErrorCode>>>>,
}

impl Hooks for DenyInHook {
    fn sign_in_completing<'a>(
        &'a self,
        _sign_in: &'a SignInCompleting,
    ) -> BoxFuture<'a, Result<HookDecision, HookError>> {
        let pending = self.pending.lock().unwrap().take();
        Box::pin(async move {
            if let Some((auth, id, token)) = pending {
                let cx = Cx::new(&auth, Caller::default());
                let input = DenySignInInput { token };
                let result = deny_sign_in(&cx, id, &input).await;
                *self.result.lock().unwrap() = Some(result.map(|_| ()).map_err(|e| e.code()));
            }
            Ok(HookDecision::Continue(()))
        })
    }
}

#[test]
fn ses_11_a_deny_during_the_confirmation_leaves_no_session_and_no_device() {
    let hook = DenyInHook::default();
    let world = World::with({
        let hook = hook.clone();
        move |builder| builder.hooks(hook)
    });
    let user = world.user(1);
    let mut attacker = Browser::default();
    sign_in(&world, &mut attacker, user).unwrap();
    let (id, token) = confirmation_link(&world);
    *hook.pending.lock().unwrap() = Some((world.auth.clone(), id, token.clone()));
    let error = confirm(&world, &mut attacker, id, &token).unwrap_err();
    assert_eq!(*hook.result.lock().unwrap(), Some(Ok(())));
    assert_eq!(error.code(), ErrorCode::ChallengeConsumed);
    assert_eq!(world.ports.store.session_count(user), 0);
    assert!(world.ports.store.devices(user).is_empty());
}

#[test]
fn ses_11_a_deny_during_the_second_factor_leaves_no_session_and_no_device() {
    let hook = DenyInHook::default();
    let world = World::with({
        let hook = hook.clone();
        move |builder| builder.feature(TwoFactor).hooks(hook)
    });
    let user = world.user(1);
    let mut attacker = Browser::default();
    sign_in(&world, &mut attacker, user).unwrap();
    let (id, token) = confirmation_link(&world);
    let body = confirm(&world, &mut attacker, id, &token).unwrap();
    let body = serde_json::to_value(&body).unwrap();
    let second: ChallengeId = body["challenge"]["id"].as_str().unwrap().parse().unwrap();
    *hook.pending.lock().unwrap() = Some((world.auth.clone(), id, token));
    let cx = world.cx(attacker.caller());
    let input = VerifyChallengeInput {
        method: FactorKind::Totp,
        token: None,
        trust_device: false,
    };
    let result = now_or_never(verify_challenge(
        &cx,
        second,
        &input,
        RawInput { body: GOOD_CODE },
    ))
    .unwrap();
    assert_eq!(*hook.result.lock().unwrap(), Some(Ok(())));
    assert_eq!(result.unwrap_err().code(), ErrorCode::ChallengeConsumed);
    assert_eq!(world.ports.store.session_count(user), 0);
    assert!(world.ports.store.devices(user).is_empty());
}

/// An action that a test runs in a hook.
type Action = Box<dyn FnOnce() + Send>;

/// A hook that runs a stored action in `sign_in_completing`, one time.
#[derive(Clone, Default)]
struct ActInHook {
    pending: Arc<Mutex<Option<Action>>>,
}

impl Hooks for ActInHook {
    fn sign_in_completing<'a>(
        &'a self,
        _sign_in: &'a SignInCompleting,
    ) -> BoxFuture<'a, Result<HookDecision, HookError>> {
        if let Some(action) = self.pending.lock().unwrap().take() {
            action();
        }
        Box::pin(async { Ok(HookDecision::Continue(())) })
    }
}

/// Completes the TOTP second factor of the challenge in the body of a sign-in reply.
fn second_factor(
    world: &World,
    browser: &mut Browser,
    body: &SignInOutput,
) -> Result<SignInOutput, AuthError> {
    let body = serde_json::to_value(body).unwrap();
    let id: ChallengeId = body["challenge"]["id"].as_str().unwrap().parse().unwrap();
    let cx = world.cx(browser.caller());
    let input = VerifyChallengeInput {
        method: FactorKind::Totp,
        token: None,
        trust_device: false,
    };
    let reply = now_or_never(verify_challenge(
        &cx,
        id,
        &input,
        RawInput { body: GOOD_CODE },
    ))
    .unwrap()?;
    browser.apply(&reply);
    Ok(reply.body)
}

#[test]
fn ses_11_a_sign_in_whose_pending_row_is_gone_at_the_last_check_keeps_no_session() {
    let hook = ActInHook::default();
    let world = World::with({
        let hook = hook.clone();
        move |builder| builder.feature(TwoFactor).hooks(hook)
    });
    let user = world.user(1);
    let mut browser = Browser::default();
    sign_in(&world, &mut browser, user).unwrap();
    let (id, token) = confirmation_link(&world);
    let body = confirm(&world, &mut browser, id, &token).unwrap();
    second_factor(&world, &mut browser, &body).unwrap();
    assert!(browser.device.is_some());
    let body = sign_in(&world, &mut browser, user).unwrap();
    let before = world.ports.store.session_count(user);
    // The delete of the known device deletes the pending row with a cascade (SES-10,
    // STO-14). A soft delete is not a cause here: the store then refuses the session
    // write before the last check (STO-19).
    let store = world.ports.store.clone();
    let device = store.devices(user)[0].id;
    *hook.pending.lock().unwrap() = Some(Box::new(move || {
        assert_eq!(
            now_or_never(store.delete_device(user, device)).unwrap(),
            Ok(true)
        );
    }));
    let error = second_factor(&world, &mut browser, &body).unwrap_err();
    assert_eq!(error.code(), ErrorCode::ChallengeConsumed);
    assert_eq!(world.ports.store.session_count(user), before);
}

#[test]
fn ses_11_a_sign_in_whose_known_device_is_gone_keeps_no_session() {
    let hook = ActInHook::default();
    let world = World::with({
        let hook = hook.clone();
        move |builder| builder.hooks(hook)
    });
    let user = world.user(1);
    let mut browser = known_browser(&world, user);
    let store = world.ports.store.clone();
    // A password reset deletes the sessions and the devices after the sign-in read the device.
    *hook.pending.lock().unwrap() = Some(Box::new(move || {
        now_or_never(store.delete_sessions(user, None))
            .unwrap()
            .unwrap();
        now_or_never(store.delete_devices(user)).unwrap().unwrap();
    }));
    let error = sign_in(&world, &mut browser, user).unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidCredentials);
    assert!(hook.pending.lock().unwrap().is_none());
    assert_eq!(world.ports.store.session_count(user), 0);
    assert!(world.ports.store.devices(user).is_empty());
}

/// A listener that runs a stored action at the first revoked session, one time.
#[derive(Clone, Default)]
struct ActOnRevocation {
    pending: Arc<Mutex<Option<Action>>>,
}

impl Listener for ActOnRevocation {
    fn on<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        event: &'a KernelEvent,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        if matches!(event, KernelEvent::SessionRevoked(_))
            && let Some(action) = self.pending.lock().unwrap().take()
        {
            action();
        }
        Box::pin(async { Ok(()) })
    }
}

impl Feature for ActOnRevocation {
    fn id(&self) -> FeatureId {
        FeatureId::Credentials
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.listener(Arc::new(self.clone()));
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
fn ses_11_a_sign_in_on_a_known_device_during_a_deny_keeps_no_session() {
    let listener = ActOnRevocation::default();
    let world = World::with({
        let listener = listener.clone();
        move |builder| builder.feature(listener)
    });
    let user = world.user(1);
    let known = known_browser(&world, user);
    let mut other = Browser::default();
    sign_in(&world, &mut other, user).unwrap();
    let (id, token) = confirmation_link(&world);
    confirm(&world, &mut other, id, &token).unwrap();
    // The deny deleted the sessions. The sign-in then completes before the next step.
    let auth = world.auth.clone();
    *listener.pending.lock().unwrap() = Some(Box::new(move || {
        let cx = Cx::new(&auth, known.caller());
        now_or_never(complete_sign_in(&cx, password(user)))
            .unwrap()
            .unwrap();
    }));
    deny(&world, id, &token).unwrap();
    assert!(listener.pending.lock().unwrap().is_none());
    assert_eq!(world.ports.store.session_count(user), 0);
    assert!(world.ports.store.devices(user).is_empty());
}

/// A listener that fails its first `fail` calls.
struct FailingListener(Mutex<u32>);

impl Listener for FailingListener {
    fn on<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _event: &'a KernelEvent,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        let mut fail = self.0.lock().unwrap();
        let failed = *fail > 0;
        *fail = fail.saturating_sub(1);
        Box::pin(async move {
            if failed {
                Err(AuthError::new(ErrorCode::Unavailable))
            } else {
                Ok(())
            }
        })
    }
}

/// A feature that registers a [`FailingListener`].
struct FailingListening(Arc<FailingListener>);

impl Feature for FailingListening {
    fn id(&self) -> FeatureId {
        FeatureId::Credentials
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.listener(self.0.clone());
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
fn arc_8_a_deny_with_a_failed_listener_completes_and_sends_one_message() {
    let listener = Arc::new(FailingListener(Mutex::new(1)));
    let world = World::with(move |builder| builder.feature(FailingListening(listener)));
    let user = world.user(1);
    sign_in(&world, &mut Browser::default(), user).unwrap();
    let (id, token) = confirmation_link(&world);
    let sent = world.ports.outbox.messages().len();
    deny(&world, id, &token).unwrap();
    world.ports.spawner.run_until_idle();
    let messages = world.ports.outbox.messages();
    assert_eq!(messages.len(), sent + 1);
    assert!(matches!(
        messages.last(),
        Some(OutboundEmail::ForcedPasswordReset(_))
    ));
    let error = deny(&world, id, &token).unwrap_err();
    assert_eq!(error.code(), ErrorCode::ChallengeExpired);
    world.ports.spawner.run_until_idle();
    assert_eq!(world.ports.outbox.messages().len(), sent + 1);
}

/// Makes a world, and a function that changes the address of `user` or deletes `user` before the
/// next token. Thus the change comes between the read of the user and the write of the link.
fn racing_world() -> (World, impl Fn(UserId, bool)) {
    use pqauth_core::user::UserStore as _;
    let entropy = pqauth_testkit::RacingEntropy::with_seed(1);
    let world = World::with({
        let entropy = entropy.clone();
        |builder| builder.entropy(entropy)
    });
    let (store, at) = (world.ports.store.clone(), world.now());
    let race = move |user: UserId, delete: bool| {
        let store = store.clone();
        entropy.before_next_token(move || {
            if delete {
                let deleted = now_or_never(store.delete_user(user, at)).unwrap();
                assert_eq!(deleted, Ok(true));
            } else {
                let email = Email::new("changed@example.com");
                let changed = now_or_never(store.set_user_email(user, &email, at)).unwrap();
                assert!(matches!(changed, Ok(Some(_))), "{changed:?}");
            }
        });
    };
    (world, race)
}

/// Gives the count of the open challenges of `user` with the purpose `purpose`.
fn open_challenges(
    world: &World,
    user: UserId,
    purpose: pqauth_core::challenge::ChallengePurpose,
) -> usize {
    let mut rows = world.ports.store.challenges();
    rows.retain(|row| {
        row.user_id == Some(user)
            && row.purpose == purpose
            && row.consumed_at.is_none()
            && row.expires_at > world.now()
    });
    rows.len()
}

/// The link goes to the address that the kernel read. After a change of the address, the old
/// mailbox must not set the password of the account (ADM-4).
#[test]
fn ses_11_crd_5_a_change_of_the_address_during_a_deny_sends_no_reset_link() {
    use pqauth_core::challenge::ChallengePurpose;
    for delete in [false, true] {
        let (world, race) = racing_world();
        let user = world.user(1);
        sign_in(&world, &mut Browser::default(), user).unwrap();
        let (id, token) = confirmation_link(&world);
        let sent = world.ports.outbox.messages().len();
        race(user, delete);
        // The answer stays the same, and the link of the deny is used.
        deny(&world, id, &token).unwrap();
        world.ports.spawner.run_until_idle();
        let messages = world.ports.outbox.messages();
        assert_eq!(messages.len(), sent, "{delete}: {messages:?}");
        let open = open_challenges(&world, user, ChallengePurpose::PasswordReset);
        assert_eq!(open, 0, "{delete}");
        assert!(deny(&world, id, &token).is_err());
    }
}

/// A confirmation link in the old mailbox must not complete the sign-in, and its "this was not me"
/// option must not lock the password.
#[test]
fn ses_11_a_change_of_the_address_during_a_sign_in_sends_no_confirmation_link() {
    use pqauth_core::challenge::ChallengePurpose;
    for delete in [false, true] {
        let (world, race) = racing_world();
        let user = world.user(1);
        race(user, delete);
        let body = sign_in(&world, &mut Browser::default(), user).unwrap();
        // The answer to the client stays the same.
        let body = serde_json::to_value(&body).unwrap();
        assert_eq!(body["status"], "challenge_required");
        let methods = serde_json::json!(["device_confirmation"]);
        assert_eq!(body["challenge"]["methods"], methods);
        world.ports.spawner.run_until_idle();
        assert_eq!(world.ports.outbox.messages(), [], "{delete}");
        let open = open_challenges(&world, user, ChallengePurpose::DeviceConfirmation);
        assert_eq!(open, 0, "{delete}");
    }
}

#[test]
fn ses_11_a_deny_of_a_pending_password_sign_in_ends_the_other_device_confirmations() {
    let world = World::new();
    let user = world.user(1);
    let kept = known_browser(&world, user);
    let mut first = Browser::default();
    sign_in(&world, &mut first, user).unwrap();
    let (first_id, first_token) = confirmation_link(&world);
    sign_in(&world, &mut Browser::default(), user).unwrap();
    let (id, token) = confirmation_link(&world);
    deny(&world, id, &token).unwrap();
    let error = confirm(&world, &mut first, first_id, &first_token).unwrap_err();
    assert_eq!(error.code(), ErrorCode::ChallengeConsumed);
    assert!(first.session.is_none());
    // The deny of a pending sign-in keeps the sessions and the devices.
    assert!(kept.session.is_some());
    assert_eq!(world.ports.store.session_count(user), 1);
    assert_eq!(world.ports.store.devices(user).len(), 1);
}

#[test]
fn ses_11_a_deny_of_a_pending_password_sign_in_ends_a_pending_second_factor_challenge() {
    let world = World::with(|builder| builder.feature(TwoFactor));
    let user = world.user(1);
    let mut owner = Browser::default();
    sign_in(&world, &mut owner, user).unwrap();
    let (id, token) = confirmation_link(&world);
    let body = confirm(&world, &mut owner, id, &token).unwrap();
    sign_in(&world, &mut Browser::default(), user).unwrap();
    let (id, token) = confirmation_link(&world);
    deny(&world, id, &token).unwrap();
    let error = second_factor(&world, &mut owner, &body).unwrap_err();
    assert_eq!(error.code(), ErrorCode::ChallengeConsumed);
    assert!(owner.session.is_none());
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn ses_11_a_repeated_deny_of_a_pending_password_sign_in_gives_the_same_result() {
    let (world, lock) = locking_world(1);
    let user = world.user(1);
    let kept = known_browser(&world, user);
    let mut first = Browser::default();
    sign_in(&world, &mut first, user).unwrap();
    let (first_id, first_token) = confirmation_link(&world);
    sign_in(&world, &mut Browser::default(), user).unwrap();
    let (id, token) = confirmation_link(&world);
    // The first deny fails at the lock. The client sends the deny again, and then a third time.
    let error = deny(&world, id, &token).unwrap_err();
    assert_eq!(error.code(), ErrorCode::Unavailable);
    deny(&world, id, &token).unwrap();
    let error = deny(&world, id, &token).unwrap_err();
    assert_eq!(error.code(), ErrorCode::ChallengeExpired);
    assert_eq!(lock.locked.lock().unwrap().as_slice(), [user]);
    let error = confirm(&world, &mut first, first_id, &first_token).unwrap_err();
    assert_eq!(error.code(), ErrorCode::ChallengeConsumed);
    let denied = world.ports.store.challenge(id).unwrap();
    assert_eq!(denied.denied_after_sign_in, Some(false));
    assert!(kept.session.is_some());
    assert_eq!(world.ports.store.session_count(user), 1);
    assert_eq!(world.ports.store.devices(user).len(), 1);
}

/// A credential lock that starts a password sign-in on a new browser, one time. Thus that
/// sign-in verified the password before the lock, and it writes its challenge during the lock.
#[derive(Clone, Default)]
struct SignInInLock(Arc<Mutex<Option<Auth>>>);

impl CredentialLock for SignInInLock {
    fn lock<'a>(&'a self, _cx: &'a Cx<'a>, user: UserId) -> BoxFuture<'a, Result<(), AuthError>> {
        let auth = self.0.lock().unwrap().take();
        Box::pin(async move {
            if let Some(auth) = auth {
                let cx = Cx::new(&auth, Browser::default().caller());
                complete_sign_in(&cx, password(user)).await?;
            }
            Ok(())
        })
    }
}

impl Feature for SignInInLock {
    fn id(&self) -> FeatureId {
        FeatureId::Credentials
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.credential_lock(Arc::new(self.clone()));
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
fn ses_11_a_sign_in_that_starts_its_challenge_during_the_lock_of_a_deny_does_not_stay_open() {
    use pqauth_core::challenge::ChallengePurpose;
    let lock = SignInInLock::default();
    let world = World::with({
        let lock = lock.clone();
        move |builder| builder.feature(lock)
    });
    let user = world.user(1);
    sign_in(&world, &mut Browser::default(), user).unwrap();
    let (id, token) = confirmation_link(&world);
    *lock.0.lock().unwrap() = Some(world.auth.clone());
    deny(&world, id, &token).unwrap();
    assert!(lock.0.lock().unwrap().is_none());
    let rows = world.ports.store.challenges();
    let started = rows
        .iter()
        .filter(|row| row.purpose == ChallengePurpose::DeviceConfirmation && row.id != id);
    assert_eq!(started.count(), 1);
    let open = open_challenges(&world, user, ChallengePurpose::DeviceConfirmation);
    assert_eq!(open, 0);
}

/// Gives the `challenge_failed` events of `sink`.
fn challenge_failures(
    sink: &pqauth_testkit::MemoryEventSink,
) -> Vec<pqauth_core::events::AuditEvent> {
    sink.events()
        .into_iter()
        .filter(|event| {
            matches!(
                event.kind,
                pqauth_core::events::EventKind::ChallengeFailed(_)
            )
        })
        .collect()
}

#[test]
fn plt_2_ses_10_the_correct_link_in_the_wrong_browser_records_challenge_failed() {
    let sink = pqauth_testkit::MemoryEventSink::new();
    let events = sink.clone();
    let world = World::with(|builder| builder.event_sink(events));
    let user = world.user(1);
    sign_in(&world, &mut Browser::default(), user).unwrap();
    let (id, token) = confirmation_link(&world);
    let error = confirm(&world, &mut Browser::default(), id, &token).unwrap_err();
    assert_eq!(error.code(), ErrorCode::WrongBrowser);
    assert_eq!(world.ports.store.challenge(id).unwrap().attempts, 0);
    let found: Vec<_> = challenge_failures(&sink)
        .into_iter()
        .map(|event| (event.kind, event.outcome, event.subject, event.method))
        .collect();
    assert_eq!(
        found,
        [(
            pqauth_core::events::EventKind::ChallengeFailed(id),
            pqauth_core::events::Outcome::Failure,
            Some(user.into()),
            Some(AuthMethod::Password)
        )]
    );
}

#[test]
fn plt_2_ses_10_a_wrong_link_token_records_challenge_failed_with_the_method_of_the_sign_in() {
    let sink = pqauth_testkit::MemoryEventSink::new();
    let events = sink.clone();
    let world = World::with(|builder| builder.event_sink(events));
    let user = world.user(1);
    let mut browser = Browser::default();
    sign_in(&world, &mut browser, user).unwrap();
    let (id, _) = confirmation_link(&world);
    let wrong = "pqc_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB";
    let error = confirm(&world, &mut browser, id, wrong).unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidToken);
    let found: Vec<_> = challenge_failures(&sink)
        .into_iter()
        .map(|event| (event.kind, event.outcome, event.subject, event.method))
        .collect();
    assert_eq!(
        found,
        [(
            pqauth_core::events::EventKind::ChallengeFailed(id),
            pqauth_core::events::Outcome::Failure,
            Some(user.into()),
            Some(AuthMethod::Password)
        )]
    );
}

#[test]
fn plt_2_ses_10_a_used_or_expired_link_in_the_wrong_browser_records_no_event() {
    let sink = pqauth_testkit::MemoryEventSink::new();
    let events = sink.clone();
    let world = World::with(|builder| builder.event_sink(events));
    let user = world.user(1);
    let mut browser = Browser::default();
    sign_in(&world, &mut browser, user).unwrap();
    let (spent, token) = confirmation_link(&world);
    confirm(&world, &mut browser, spent, &token).unwrap();
    let error = confirm(&world, &mut Browser::default(), spent, &token).unwrap_err();
    assert_eq!(error.code(), ErrorCode::WrongBrowser);
    let mut late = Browser::default();
    sign_in(&world, &mut late, world.user(2)).unwrap();
    let (expired, token) = confirmation_link(&world);
    world.advance(DAY);
    let error = confirm(&world, &mut Browser::default(), expired, &token).unwrap_err();
    assert_eq!(error.code(), ErrorCode::WrongBrowser);
    assert_eq!(challenge_failures(&sink), []);
}

/// What the deletion of the new passkeys saw at each call (PKY-11).
#[derive(Debug, Clone, PartialEq, Eq)]
struct RevocationCall {
    user: UserId,
    since: pqauth_types::Timestamp,
    /// The count of the sessions of the user at the call.
    sessions: usize,
    /// `true` if the registration challenge of the user was still open at the call.
    open_registration: bool,
}

/// A deletion of the new passkeys that keeps each call. It fails the first `fail` calls, and
/// then it gives `gives`.
struct RecordingRevocation {
    fail: Mutex<u32>,
    calls: Mutex<Vec<RevocationCall>>,
    store: pqauth_testkit::MemoryStore,
    registration: Mutex<Option<ChallengeId>>,
    gives: Mutex<Committed<Vec<SessionId>>>,
}

impl PasskeyRevocation for RecordingRevocation {
    fn delete_added_since<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        user: UserId,
        since: pqauth_types::Timestamp,
        _now: pqauth_types::Timestamp,
    ) -> BoxFuture<'a, Result<Committed<Vec<SessionId>>, AuthError>> {
        let registration = *self.registration.lock().unwrap();
        let open_registration = registration
            .and_then(|id| self.store.challenge(id))
            .is_some_and(|challenge| challenge.consumed_at.is_none());
        self.calls.lock().unwrap().push(RevocationCall {
            user,
            since,
            sessions: self.store.session_count(user),
            open_registration,
        });
        let mut fail = self.fail.lock().unwrap();
        let failed = *fail > 0;
        *fail = fail.saturating_sub(1);
        let gives = self.gives.lock().unwrap().clone();
        Box::pin(async move {
            if failed {
                Err(AuthError::new(ErrorCode::Unavailable))
            } else {
                Ok(gives)
            }
        })
    }
}

/// A feature that registers a [`RecordingRevocation`].
struct Revoking(Arc<RecordingRevocation>);

impl Feature for Revoking {
    fn id(&self) -> FeatureId {
        FeatureId::Passkeys
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.passkey_revocation(self.0.clone());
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

fn revoking_world(fail: u32) -> (World, Arc<RecordingRevocation>) {
    let ports = TestPorts::new();
    let revocation = Arc::new(RecordingRevocation {
        fail: Mutex::new(fail),
        calls: Mutex::new(Vec::new()),
        store: ports.store.clone(),
        registration: Mutex::new(None),
        gives: Mutex::new(Committed::readable(Vec::new())),
    });
    let feature = Revoking(Arc::clone(&revocation));
    (
        World::with_ports(ports, |builder| builder.feature(feature)),
        revocation,
    )
}

/// Writes an open registration challenge of a passkey for `user` (PKY-9).
fn open_registration(world: &World, revocation: &RecordingRevocation, user: UserId) {
    use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore as _};
    let id = ChallengeId::new(world.now(), [7; 10]).unwrap();
    let challenge = Challenge {
        id,
        purpose: ChallengePurpose::PasskeyRegistration,
        user_id: Some(user),
        secret_digest: None,
        attempts: 0,
        max_attempts: 1,
        created_at: world.now(),
        expires_at: world.now_plus(Duration::from_mins(5)),
        consumed_at: None,
        denied_after_sign_in: None,
    };
    now_or_never(world.ports.store.replace_challenge(&challenge))
        .unwrap()
        .unwrap();
    *revocation.registration.lock().unwrap() = Some(id);
}

#[test]
fn pky_11_a_deny_after_a_completed_sign_in_deletes_the_passkeys_added_since_its_start() {
    let (world, revocation) = revoking_world(0);
    let user = world.user(1);
    let _kept = known_browser(&world, user);
    world.advance(Duration::from_mins(1));
    let mut attacker = Browser::default();
    sign_in(&world, &mut attacker, user).unwrap();
    let start = world.now();
    let (id, token) = confirmation_link(&world);
    world.advance(Duration::from_mins(1));
    confirm(&world, &mut attacker, id, &token).unwrap();
    open_registration(&world, &revocation, user);
    world.advance(Duration::from_mins(1));
    deny(&world, id, &token).unwrap();
    let expected = RevocationCall {
        user,
        since: start,
        // The batch of the feature deletes the sessions. The kernel deletes none before it.
        sessions: 2,
        // The open registrations end before the passkeys.
        open_registration: false,
    };
    assert_eq!(revocation.calls.lock().unwrap().as_slice(), [expected]);
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn pky_11_a_deny_of_a_sign_in_that_did_not_complete_deletes_no_passkey() {
    let (world, revocation) = revoking_world(0);
    let user = world.user(1);
    let mut attacker = Browser::default();
    sign_in(&world, &mut attacker, user).unwrap();
    let (id, token) = confirmation_link(&world);
    deny(&world, id, &token).unwrap();
    assert_eq!(revocation.calls.lock().unwrap().as_slice(), []);
}

#[test]
fn pky_11_a_failed_deletion_of_the_passkeys_fails_the_deny_and_a_retry_does_it_again() {
    let (world, revocation) = revoking_world(1);
    let user = world.user(1);
    let mut attacker = Browser::default();
    sign_in(&world, &mut attacker, user).unwrap();
    let (id, token) = confirmation_link(&world);
    confirm(&world, &mut attacker, id, &token).unwrap();
    world.ports.spawner.run_until_idle();
    let sent = world.ports.outbox.messages().len();
    let error = deny(&world, id, &token).unwrap_err();
    assert_eq!(error.code(), ErrorCode::Unavailable);
    // The sessions stay until the passkeys are gone, and no message goes.
    assert_eq!(world.ports.store.session_count(user), 1);
    world.ports.spawner.run_until_idle();
    assert_eq!(world.ports.outbox.messages().len(), sent);
    deny(&world, id, &token).unwrap();
    assert_eq!(revocation.calls.lock().unwrap().len(), 2);
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn pky_11_sto_3_the_deny_emits_the_sessions_of_the_batch_and_gives_its_row_error_after_the_steps() {
    let log = Arc::new(EventLog::default());
    let ports = TestPorts::new();
    let revocation = Arc::new(RecordingRevocation {
        fail: Mutex::new(0),
        calls: Mutex::new(Vec::new()),
        store: ports.store.clone(),
        registration: Mutex::new(None),
        gives: Mutex::new(Committed::readable(Vec::new())),
    });
    let listener = Arc::clone(&log);
    let feature = Revoking(Arc::clone(&revocation));
    let world = World::with_ports(ports, move |builder| {
        builder.feature(feature).feature(Listening(listener))
    });
    let user = world.user(1);
    let mut attacker = Browser::default();
    sign_in(&world, &mut attacker, user).unwrap();
    let (id, token) = confirmation_link(&world);
    confirm(&world, &mut attacker, id, &token).unwrap();
    let batch = SessionId::new(world.now(), [8; 10]).unwrap();
    let gives = Committed::new(vec![batch], Err(StoreError::InvalidRow));
    *revocation.gives.lock().unwrap() = gives;
    let error = deny(&world, id, &token).unwrap_err();
    assert_eq!(error.code(), ErrorCode::Internal);
    let revoked: Vec<SessionId> = log
        .events()
        .into_iter()
        .filter_map(|event| match event {
            KernelEvent::SessionRevoked(session) => Some(session),
            _ => None,
        })
        .collect();
    // The session of the batch, then the session that the kernel deletes after the batch.
    assert_eq!(revoked.len(), 2, "{revoked:?}");
    assert_eq!(revoked[0], batch);
    assert!(log.events().contains(&KernelEvent::SignInDenied(user)));
    // The steps are complete. Thus the link expires.
    let link = world.ports.store.challenge(id).unwrap();
    assert!(link.expires_at <= world.now());
}

/// A world with a [`RecordingRevocation`] that gives `gives`, and a log of the events (PKY-11).
fn logged_revoking_world(
    gives: Committed<Vec<SessionId>>,
) -> (World, Arc<RecordingRevocation>, Arc<EventLog>) {
    let log = Arc::new(EventLog::default());
    let ports = TestPorts::new();
    let revocation = Arc::new(RecordingRevocation {
        fail: Mutex::new(0),
        calls: Mutex::new(Vec::new()),
        store: ports.store.clone(),
        registration: Mutex::new(None),
        gives: Mutex::new(gives),
    });
    let listener = Arc::clone(&log);
    let feature = Revoking(Arc::clone(&revocation));
    let world = World::with_ports(ports, move |builder| {
        builder.feature(feature).feature(Listening(listener))
    });
    (world, revocation, log)
}

/// Gives the store error in the source of `error`.
fn store_error(error: &AuthError) -> Option<StoreError> {
    std::error::Error::source(error)?
        .downcast_ref::<StoreError>()
        .copied()
}

/// Does a deny after a completed sign-in. `fail` makes a step after the batch fail. Then it
/// examines the first deny and a second deny (STO-3, SES-11).
fn deny_with_a_failure_after_the_batch(
    gives: Committed<Vec<SessionId>>,
    fail: impl FnOnce(&pqauth_testkit::MemoryStore),
    first_error: StoreError,
) {
    let (world, revocation, log) = logged_revoking_world(gives);
    let user = world.user(1);
    let mut attacker = Browser::default();
    sign_in(&world, &mut attacker, user).unwrap();
    let (id, token) = confirmation_link(&world);
    confirm(&world, &mut attacker, id, &token).unwrap();
    world.ports.spawner.run_until_idle();
    let sent = world.ports.outbox.messages().len();
    fail(&world.ports.store);
    let error = deny(&world, id, &token).unwrap_err();
    assert_eq!(error.code(), ErrorCode::Internal);
    assert_eq!(store_error(&error), Some(first_error));
    // The steps after the failure are done.
    assert!(log.events().contains(&KernelEvent::SignInDenied(user)));
    world.ports.spawner.run_until_idle();
    let messages = world.ports.outbox.messages();
    assert_eq!(messages.len(), sent + 1);
    assert!(matches!(
        messages.last(),
        Some(OutboundEmail::ForcedPasswordReset(_))
    ));
    // A deletion failed. Thus the link stays open, and the client can send the deny again.
    let link = world.ports.store.challenge(id).unwrap();
    assert!(link.expires_at > world.now());
    *revocation.gives.lock().unwrap() = Committed::readable(Vec::new());
    deny(&world, id, &token).unwrap();
    assert_eq!(revocation.calls.lock().unwrap().len(), 2);
    assert_eq!(world.ports.store.session_count(user), 0);
    assert!(world.ports.store.devices(user).is_empty());
    let link = world.ports.store.challenge(id).unwrap();
    assert!(link.expires_at <= world.now());
}

#[test]
fn sto_3_ses_11_a_failed_device_deletion_after_the_batch_does_not_stop_the_steps() {
    deny_with_a_failure_after_the_batch(
        Committed::readable(Vec::new()),
        pqauth_testkit::MemoryStore::fail_next_device_deletion,
        StoreError::Unavailable,
    );
}

#[test]
fn sto_3_ses_11_a_failed_session_deletion_after_the_batch_does_not_stop_the_steps() {
    deny_with_a_failure_after_the_batch(
        Committed::readable(Vec::new()),
        pqauth_testkit::MemoryStore::fail_next_session_deletion,
        StoreError::Unavailable,
    );
}

#[test]
fn sto_3_ses_11_a_row_error_and_a_later_failure_give_the_row_error_and_keep_the_link_open() {
    deny_with_a_failure_after_the_batch(
        Committed::new(Vec::new(), Err(StoreError::InvalidRow)),
        pqauth_testkit::MemoryStore::fail_next_device_deletion,
        StoreError::InvalidRow,
    );
}
