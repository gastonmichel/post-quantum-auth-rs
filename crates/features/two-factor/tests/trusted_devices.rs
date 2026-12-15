//! "Do not ask again on this device" (TFA-5): the skip of the second factor on a known
//! device, its end, and the list and the clear of the skips.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;
use std::sync::{Arc, Mutex};

use pqauth_core::contracts::{Authenticated, Contracts, SecondFactorSkipPolicy};
use pqauth_core::device::{DEVICE_COOKIE, DeviceStore as _};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::hooks::{HookDecision, HookError, Hooks, SignInCompleting};
use pqauth_core::operation::{OperationId, SessionEffect};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::session::{AuthMethod, SessionConfig, SessionStore as _, Strength};
use pqauth_core::sign_in::{CHALLENGE_COOKIE, SignInOutput, complete_sign_in, sign_in_reply};
use pqauth_core::{AuthError, Caller, Cx, ErrorCode, Transport};
use pqauth_testkit::{MemoryStore, now_or_never};
use pqauth_types::{ChallengeId, Secret, Timestamp, UserId};
use world::{Browser, SESSION_COOKIE, World, json, problem, text};

const DAY: Duration = Duration::from_hours(24);

/// Passes the first factor of `user` in `browser`, which sends its device cookie.
fn first_factor(world: &World, browser: &mut Browser, user: UserId) -> SignInOutput {
    let cookie = |name: &str| browser.cookies.get(name).cloned().map(Secret::new);
    let caller = Caller {
        known_device: cookie(DEVICE_COOKIE),
        ..Caller::default()
    };
    let cx = Cx::new(&world.auth, caller);
    let attempt = Authenticated::new(user).method(AuthMethod::EmailLink, Strength::Symmetric);
    let outcome = now_or_never(complete_sign_in(&cx, attempt))
        .unwrap()
        .unwrap();
    let reply = sign_in_reply(&cx, outcome).unwrap();
    for state in reply.effects.client_state {
        match state.value {
            Some(value) => browser.cookies.insert(state.name.to_owned(), value),
            None => browser.cookies.remove(state.name),
        };
    }
    if let SessionEffect::Issue(issued) = reply.effects.session {
        let token = issued.token.expose_secret().to_owned();
        browser.cookies.insert(String::from(SESSION_COOKIE), token);
    }
    reply.body
}

/// Signs `user` in with a TOTP code. With `trust`, the answer asks for the skip.
fn sign_in(world: &World, browser: &mut Browser, user: UserId, secret: &str, trust: bool) {
    let id = first_factor(world, browser, user).challenge.unwrap().id;
    answer(world, browser, id, secret, trust);
}

fn answer(world: &World, browser: &mut Browser, id: ChallengeId, secret: &str, trust: bool) {
    let body = serde_json::json!({
        "method": "totp", "code": world.code(secret), "trust_device": trust,
    });
    let response = world.verify(browser, id, &body);
    assert_eq!(response.status(), 200, "{}", text(&response));
    assert_eq!(json(&response)["session"]["assurance"], 2);
    world.advance(Duration::from_secs(30));
}

/// Gives `true` if the next sign-in in `browser` asks for a second factor.
fn asks(world: &World, browser: &mut Browser, user: UserId) -> bool {
    let output = first_factor(world, browser, user);
    if let Some(session) = &output.session {
        assert_eq!(session.assurance, 1);
    }
    output.challenge.is_some()
}

/// Gives the time of the skip of each device of `user`.
fn skips(world: &World, user: UserId) -> Vec<Option<Timestamp>> {
    let devices = world.ports.store.devices(user);
    devices.iter().map(|d| d.skip_second_factor_until).collect()
}

fn plus(at: Timestamp, by: Duration) -> Timestamp {
    let by = i64::try_from(by.as_micros()).unwrap();
    Timestamp::from_unix_micros(at.unix_micros() + by).unwrap()
}

/// A user with a factor and a browser whose device has the skip.
fn trusted(world: &World) -> (UserId, String, Browser) {
    let user = world.user(1);
    let (secret, _) = world.enrolled(user);
    let mut browser = Browser::default();
    sign_in(world, &mut browser, user, &secret, true);
    (user, secret, browser)
}

fn world_with_skip(period: Option<Duration>) -> World {
    let mut config = SessionConfig::default();
    config.second_factor_skip = period;
    World::with(|builder| builder.sessions(config))
}

#[test]
fn tfa_5_the_gate_does_not_ask_again_on_a_device_with_the_skip() {
    let world = World::new();
    let (user, _, mut browser) = trusted(&world);
    assert!(!asks(&world, &mut browser, user));
}

/// A hook that deletes the sessions and the devices of a user, as a password reset does. It
/// runs one time, after the gate read the skip and before the kernel writes the session.
#[derive(Clone, Default)]
struct ResetInHook(Arc<Mutex<Option<(MemoryStore, UserId)>>>);

impl Hooks for ResetInHook {
    fn sign_in_completing<'a>(
        &'a self,
        _sign_in: &'a SignInCompleting,
    ) -> BoxFuture<'a, Result<HookDecision, HookError>> {
        if let Some((store, user)) = self.0.lock().unwrap().take() {
            now_or_never(store.delete_sessions(user, None))
                .unwrap()
                .unwrap();
            now_or_never(store.delete_devices(user)).unwrap().unwrap();
        }
        Box::pin(async { Ok(HookDecision::Continue(())) })
    }
}

#[test]
fn tfa_5_ses_11_a_skip_on_a_device_that_a_reset_deletes_gives_no_session() {
    let hook = ResetInHook::default();
    let world = World::with({
        let hook = hook.clone();
        move |builder| builder.hooks(hook)
    });
    let (user, _, browser) = trusted(&world);
    *hook.0.lock().unwrap() = Some((world.ports.store.clone(), user));
    let caller = Caller {
        known_device: Some(Secret::new(browser.cookies[DEVICE_COOKIE].clone())),
        ..Caller::default()
    };
    let cx = Cx::new(&world.auth, caller);
    let attempt = Authenticated::new(user).method(AuthMethod::Password, Strength::Symmetric);
    let result = now_or_never(complete_sign_in(&cx, attempt)).unwrap();
    assert!(hook.0.lock().unwrap().is_none());
    assert_eq!(result.unwrap_err().code(), ErrorCode::InvalidCredentials);
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn tfa_5_the_gate_asks_again_when_the_answer_did_not_ask_for_the_skip() {
    let world = World::new();
    let user = world.user(1);
    let (secret, _) = world.enrolled(user);
    let mut browser = Browser::default();
    sign_in(&world, &mut browser, user, &secret, false);
    assert_eq!(skips(&world, user), [None]);
    assert!(asks(&world, &mut browser, user));
}

#[test]
fn tfa_5_a_device_that_was_known_before_the_sign_in_can_also_get_the_skip() {
    let world = World::new();
    let user = world.user(1);
    let (secret, _) = world.enrolled(user);
    let mut browser = Browser::default();
    sign_in(&world, &mut browser, user, &secret, false);
    sign_in(&world, &mut browser, user, &secret, true);
    assert_eq!(skips(&world, user).len(), 1);
    assert!(!asks(&world, &mut browser, user));
}

#[test]
fn tfa_5_a_recovery_code_can_also_set_the_skip() {
    let world = World::new();
    let user = world.user(1);
    let (_, codes) = world.enrolled(user);
    let mut browser = Browser::default();
    let id = first_factor(&world, &mut browser, user)
        .challenge
        .unwrap()
        .id;
    let body = serde_json::json!({
        "method": "recovery_code", "code": codes[0], "trust_device": true,
    });
    assert_eq!(world.verify(&mut browser, id, &body).status(), 200);
    assert!(!asks(&world, &mut browser, user));
}

#[test]
fn tfa_5_the_skip_ends_30_days_after_the_user_sets_it_and_use_does_not_extend_it() {
    let world = World::new();
    let user = world.user(1);
    let (secret, _) = world.enrolled(user);
    let mut browser = Browser::default();
    let set_at = world.now();
    sign_in(&world, &mut browser, user, &secret, true);
    let until = plus(set_at, 30 * DAY);
    assert_eq!(skips(&world, user), [Some(until)]);
    world.advance(29 * DAY);
    assert!(!asks(&world, &mut browser, user));
    assert_eq!(skips(&world, user), [Some(until)]);
    world.advance(DAY);
    assert!(asks(&world, &mut browser, user));
}

#[test]
fn tfa_5_the_configuration_changes_the_period() {
    let world = world_with_skip(Some(2 * DAY));
    let (user, _, mut browser) = trusted(&world);
    world.advance(DAY);
    assert!(!asks(&world, &mut browser, user));
    world.advance(DAY);
    assert!(asks(&world, &mut browser, user));
}

#[test]
fn tfa_5_the_configuration_removes_the_option() {
    for period in [None, Some(Duration::ZERO)] {
        let world = world_with_skip(period);
        let user = world.user(1);
        let (secret, _) = world.enrolled(user);
        let mut browser = Browser::default();
        let challenge = first_factor(&world, &mut browser, user).challenge.unwrap();
        assert!(!challenge.trust_device_available);
        // The answer asks for the skip. The sign-in completes with no skip.
        answer(&world, &mut browser, challenge.id, &secret, true);
        assert_eq!(skips(&world, user), [None]);
        assert!(asks(&world, &mut browser, user));
    }
}

#[test]
fn tfa_5_a_skip_has_no_effect_after_the_configuration_removes_the_option() {
    let world = World::new();
    let (user, _, mut browser) = trusted(&world);
    let mut config = SessionConfig::default();
    config.second_factor_skip = None;
    let world = World::with_ports(world.ports, |builder| builder.sessions(config));
    assert!(asks(&world, &mut browser, user));
}

#[test]
fn tfa_5_the_response_of_a_challenge_tells_if_the_option_is_available() {
    let world = World::new();
    let user = world.user(1);
    world.enrolled(user);
    let output = first_factor(&world, &mut Browser::default(), user);
    let body = serde_json::to_value(&output).unwrap();
    assert_eq!(body["challenge"]["trust_device_available"], true);
}

#[test]
fn tfa_5_a_bearer_client_has_no_device_and_thus_no_option() {
    let world = World::new();
    let user = world.user(1);
    world.enrolled(user);
    let caller = Caller {
        transport: Transport::Body,
        ..Caller::default()
    };
    let cx = Cx::new(&world.auth, caller);
    let attempt = Authenticated::new(user).method(AuthMethod::EmailLink, Strength::Symmetric);
    let outcome = now_or_never(complete_sign_in(&cx, attempt))
        .unwrap()
        .unwrap();
    let body = sign_in_reply(&cx, outcome).unwrap().body;
    assert!(!body.challenge.unwrap().trust_device_available);
}

#[test]
fn tfa_5_a_bearer_client_that_sends_a_device_token_must_answer() {
    let world = World::new();
    let (user, _, browser) = trusted(&world);
    let caller = Caller {
        transport: Transport::Body,
        known_device: Some(Secret::new(browser.cookies[DEVICE_COOKIE].clone())),
        ..Caller::default()
    };
    let cx = Cx::new(&world.auth, caller);
    let attempt = Authenticated::new(user).method(AuthMethod::EmailLink, Strength::Symmetric);
    let outcome = now_or_never(complete_sign_in(&cx, attempt))
        .unwrap()
        .unwrap();
    assert!(
        sign_in_reply(&cx, outcome)
            .unwrap()
            .body
            .challenge
            .is_some()
    );
}

#[test]
fn tfa_5_a_different_browser_must_answer() {
    let world = World::new();
    let (user, _, _) = trusted(&world);
    assert!(asks(&world, &mut Browser::default(), user));
}

#[test]
fn tfa_5_the_skip_of_one_user_does_not_help_a_different_user_in_the_same_browser() {
    let world = World::new();
    let (ada, _, mut browser) = trusted(&world);
    let bob = world.user(2);
    let (secret, _) = world.enrolled(bob);
    let of_ada = skips(&world, ada);
    let id = first_factor(&world, &mut browser, bob)
        .challenge
        .unwrap()
        .id;
    answer(&world, &mut browser, id, &secret, true);
    // Bob has the skip on a device of Bob only.
    assert_eq!(skips(&world, ada), of_ada);
    assert_eq!(skips(&world, bob).len(), 1);
}

#[test]
fn tfa_5_a_wrong_answer_sets_no_skip() {
    let world = World::new();
    let user = world.user(1);
    world.enrolled(user);
    let mut browser = Browser::default();
    let id = first_factor(&world, &mut browser, user)
        .challenge
        .unwrap()
        .id;
    let body = serde_json::json!({"method": "totp", "code": "x", "trust_device": true});
    let response = world.verify(&mut browser, id, &body);
    assert_eq!(problem(&response).1, "invalid_credentials");
    assert_eq!(skips(&world, user), []);
}

#[test]
fn tfa_5_ses_5_a_skip_never_helps_a_step_up() {
    let world = World::new();
    let (user, secret, mut browser) = trusted(&world);
    assert!(!asks(&world, &mut browser, user));
    let path = "/v1/reauthenticate";
    let wrong = browser.post(&world, path, r#"{"method": "totp", "code": "x"}"#);
    assert_eq!(problem(&wrong).1, "invalid_credentials");
    let assurance = |world: &World| {
        let found = now_or_never(world.ports.store.list_sessions(user, world.now()));
        let mut all: Vec<u8> = found
            .unwrap()
            .unwrap()
            .iter()
            .map(|s| s.0.fresh_assurance)
            .collect();
        all.sort_unstable();
        all
    };
    let before = assurance(&world);
    let body = serde_json::json!({"method": "totp", "code": world.code(&secret)});
    let response = browser.post(&world, path, &body.to_string());
    assert!(response.status().is_success(), "{}", text(&response));
    assert_eq!(before, [1, 1, 2]);
    assert_eq!(assurance(&world), [1, 2, 2]);
}

#[test]
fn tfa_5_each_change_of_a_factor_makes_the_gate_ask_again() {
    let world = World::new();
    let (user, secret, mut browser) = trusted(&world);
    let mut session = world.session_browser(user, 1);
    let response = session.post(&world, "/v1/two-factor/recovery-codes", "{}");
    assert_eq!(response.status(), 200);
    assert!(asks(&world, &mut browser, user));
    sign_in(&world, &mut browser, user, &secret, true);
    assert_eq!(session.delete(&world, "/v1/two-factor/totp").status(), 204);
    world.enrolled(user);
    assert!(asks(&world, &mut browser, user));
}

#[test]
fn tfa_5_a_sign_in_that_started_before_a_change_of_a_factor_sets_no_skip() {
    let world = World::new();
    let user = world.user(1);
    let (secret, _) = world.enrolled(user);
    let mut browser = Browser::default();
    let id = first_factor(&world, &mut browser, user)
        .challenge
        .unwrap()
        .id;
    let mut session = world.session_browser(user, 1);
    let response = session.post(&world, "/v1/two-factor/recovery-codes", "{}");
    assert_eq!(response.status(), 200);
    answer(&world, &mut browser, id, &secret, true);
    assert!(asks(&world, &mut browser, user));
}

/// A test feature with the rule "this user can never skip" (TFA-8).
struct NeverSkips(UserId);

impl SecondFactorSkipPolicy for NeverSkips {
    fn never_skips<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async move { Ok(user == self.0) })
    }
}

impl Feature for NeverSkips {
    fn id(&self) -> FeatureId {
        FeatureId::Admin
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.second_factor_skip_policy(Arc::new(NeverSkips(self.0)));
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
fn tfa_5_tfa_8_a_user_under_a_policy_gets_no_option_and_the_old_skips_have_no_effect() {
    let world = World::new();
    let (ada, secret, mut browser) = trusted(&world);
    let bob = world.user(2);
    world.enrolled(bob);
    let world = World::with_ports(world.ports, |builder| builder.feature(NeverSkips(ada)));
    let challenge = first_factor(&world, &mut browser, ada).challenge.unwrap();
    assert!(!challenge.trust_device_available);
    let before = skips(&world, ada);
    world.advance(DAY);
    let id = first_factor(&world, &mut browser, ada)
        .challenge
        .unwrap()
        .id;
    answer(&world, &mut browser, id, &secret, true);
    assert_eq!(skips(&world, ada), before);
    let response = browser.get(&world, "/v1/devices");
    assert!(
        json(&response)["items"][0]
            .get("skip_second_factor_until")
            .is_none()
    );
    // The rule is for one user only.
    let output = first_factor(&world, &mut Browser::default(), bob);
    assert!(output.challenge.unwrap().trust_device_available);
}

#[test]
fn tfa_5_the_device_list_and_the_status_show_the_skip_until_it_ends() {
    let world = World::new();
    let set_at = world.now();
    let (user, _, mut browser) = trusted(&world);
    // The enrollment moves the clock to the next time step before the sign-in.
    let until = plus(set_at, 30 * DAY + Duration::from_secs(30));
    assert_eq!(skips(&world, user), [Some(until)]);
    let listed = json(&browser.get(&world, "/v1/devices"));
    assert_eq!(
        listed["items"][0]["skip_second_factor_until"],
        serde_json::to_value(until).unwrap()
    );
    let status = json(&browser.get(&world, "/v1/two-factor"));
    assert_eq!(status["trusted_devices"], listed["items"]);
    world.advance(30 * DAY);
    let mut session = world.session_browser(user, 1);
    let listed = json(&session.get(&world, "/v1/devices"));
    assert_eq!(listed["items"].as_array().unwrap().len(), 1);
    assert!(listed["items"][0].get("skip_second_factor_until").is_none());
    let status = json(&session.get(&world, "/v1/two-factor"));
    assert_eq!(status["trusted_devices"], serde_json::json!([]));
}

#[test]
fn tfa_5_the_user_clears_the_skip_and_the_device_stays_known() {
    let world = World::new();
    let (user, _, mut browser) = trusted(&world);
    let device = world.ports.store.devices(user)[0].id;
    let path = format!("/v1/two-factor/trusted-devices/{device}");
    // The route of the spec needs a session. The session can be old.
    world.advance(DAY);
    let response = browser.delete(&world, &path);
    assert_eq!(response.status(), 204, "{}", text(&response));
    assert_eq!(skips(&world, user), [None]);
    assert!(asks(&world, &mut browser, user));
    let again = browser.delete(&world, &path);
    assert_eq!(problem(&again), (404, String::from("not_found")));
}

#[test]
fn tfa_5_a_clear_needs_a_session_and_a_device_of_the_user() {
    let world = World::new();
    let (ada, _, _) = trusted(&world);
    let bob = world.user(2);
    let before = skips(&world, ada);
    let device = world.ports.store.devices(ada)[0].id;
    let path = format!("/v1/two-factor/trusted-devices/{device}");
    let anonymous = Browser::default().delete(&world, &path);
    assert_eq!(problem(&anonymous).1, "unauthenticated");
    let other = world.session_browser(bob, 1).delete(&world, &path);
    assert_eq!(problem(&other).1, "not_found");
    let mut session = world.session_browser(ada, 2);
    let wrong = session.delete(&world, "/v1/two-factor/trusted-devices/x");
    assert_eq!(problem(&wrong).1, "malformed_request");
    assert_eq!(skips(&world, ada), before);
}

#[test]
fn tfa_5_a_reset_that_deletes_the_devices_leaves_no_skip() {
    let world = World::new();
    let (user, _, mut browser) = trusted(&world);
    now_or_never(world.ports.store.delete_devices(user))
        .unwrap()
        .unwrap();
    assert!(asks(&world, &mut browser, user));
    assert!(browser.cookies.contains_key(CHALLENGE_COOKIE));
}
