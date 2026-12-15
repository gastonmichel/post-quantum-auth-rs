//! The enrollment of a user who must have a second factor (TFA-8): the two routes with the
//! challenge identifier, the setting `required_for_all`, and the removal of the factor.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use http::{Method, Request, Response};
use pqauth_core::challenge::ChallengeStore as _;
use pqauth_core::contracts::{
    Authenticated, Contracts, FactorKind, SecondFactorRequirement, SecondFactorRule,
};
use pqauth_core::device::{DEVICE_COOKIE, DeviceStore as _};
use pqauth_core::events::EventKind;
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::hooks::{HookDecision, HookError, Hooks, SignInCompleting};
use pqauth_core::mail::{OutboundEmail, SecondFactorChange};
use pqauth_core::operation::OperationId;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::session::SessionStore as _;
use pqauth_core::sign_in::{CHALLENGE_COOKIE, SignInOutcome, complete_sign_in};
use pqauth_core::{AuthError, Caller, Cx, ErrorCode};
use pqauth_http::{AuthService, Buffered, PeerAddress};
use pqauth_testkit::{MemoryEventSink, TestPorts, now_or_never};
use pqauth_two_factor::TwoFactorConfig;
use pqauth_two_factor::store::{TotpStatus, TwoFactorStore as _};
use pqauth_types::{ChallengeId, DeviceId, Secret, UserId};
use serde_json::Value;
use world::double::Hooked;
use world::{Browser, CLIENT, SESSION_COOKIE, World, json, problem, text, without_limits};

const STEP: Duration = Duration::from_secs(30);

/// A test feature with a rule of TFA-8 for each user, as the admin feature has for an
/// administrator.
#[derive(Clone, Copy)]
struct Rule(Result<SecondFactorRule, ErrorCode>);

impl SecondFactorRequirement for Rule {
    fn rule<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<SecondFactorRule, AuthError>> {
        Box::pin(async { self.0.map_err(AuthError::new) })
    }
}

impl Feature for Rule {
    fn id(&self) -> FeatureId {
        FeatureId::Admin
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.second_factor_requirement(Arc::new(*self));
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

const STRICT: Rule = Rule(Ok(SecondFactorRule::NecessaryNotMailbox));

/// A world with the strict rule, and with limits of ARC-7 that stop no test.
fn strict() -> World {
    World::with(|builder| without_limits(builder).feature(STRICT))
}

/// As [`strict`], with a store double.
fn hooked() -> (World, Hooked) {
    let double = OnceLock::new();
    let world = World::with_store(
        |ports| {
            double
                .get_or_init(|| Hooked::new(ports.store.clone()))
                .clone()
        },
        |builder| without_limits(builder).feature(STRICT),
    );
    (world, double.into_inner().unwrap())
}

fn start(id: ChallengeId) -> String {
    format!("/v1/challenges/{id}/totp-enrollment")
}

fn confirm(id: ChallengeId) -> String {
    format!("/v1/challenges/{id}/totp-enrollment/confirm")
}

fn answer(code: &str) -> String {
    serde_json::json!({ "code": code }).to_string()
}

/// Asks for a secret with the challenge `id`, and gives the secret in base32.
#[track_caller]
fn secret(world: &World, browser: &mut Browser, id: ChallengeId) -> String {
    let response = browser.post(world, &start(id), "{}");
    assert_eq!(response.status(), 200, "{}", text(&response));
    json(&response)["secret"].as_str().unwrap().to_owned()
}

/// Gives a six-digit code that is not `good`.
fn wrong(good: &str) -> &'static str {
    if good == "000000" { "000001" } else { "000000" }
}

#[track_caller]
fn assert_problem(response: &Response<Buffered>, status: u16, code: &str) {
    assert_eq!(problem(response), (status, String::from(code)));
}

/// Gives the status of the TOTP row of `user`, if the user has one.
fn factor(world: &World, user: UserId) -> Option<TotpStatus> {
    let row = now_or_never(world.ports.store.find_totp(user)).unwrap();
    row.unwrap().map(|row| row.status)
}

fn recovery_codes(world: &World, user: UserId) -> u32 {
    let count = world.ports.store.count_recovery_codes(user);
    now_or_never(count).unwrap().unwrap()
}

/// Enrolls `user` with a pending sign-in. Gives the browser, the secret and the body.
fn enroll(world: &World, user: UserId) -> (Browser, String, Value) {
    let (id, mut browser) = world.pending(user);
    let secret = secret(world, &mut browser, id);
    let response = browser.post(world, &confirm(id), &answer(&world.code(&secret)));
    assert_eq!(response.status(), 200, "{}", text(&response));
    world.advance(STEP);
    (browser, secret, json(&response))
}

#[test]
fn tfa_8_the_enrollment_gives_the_session_and_the_recovery_codes_one_time() {
    let world = strict();
    let user = world.user(1);
    let (id, mut browser) = world.pending(user);
    assert_eq!(world.ports.store.session_count(user), 0);

    let response = browser.post(&world, &start(id), "{}");
    assert_eq!(response.status(), 200, "{}", text(&response));
    let body = json(&response);
    let secret = body["secret"].as_str().unwrap().to_owned();
    let uri = body["otpauth_uri"].as_str().unwrap();
    assert!(uri.starts_with("otpauth://totp/pqauth:user1%40example.com?"));
    assert!(uri.contains(&format!("secret={secret}&")) && uri.contains("algorithm=SHA256"));
    assert_eq!(factor(&world, user), Some(TotpStatus::Pending));
    assert_eq!(world.ports.store.session_count(user), 0);

    let response = browser.post(&world, &confirm(id), &answer(&world.code(&secret)));
    assert_eq!(response.status(), 200, "{}", text(&response));
    let body = json(&response);
    assert_eq!(body["status"], "complete");
    assert_eq!(body["user"]["email"], "user1@example.com");
    assert_eq!(
        body["session"]["methods"],
        serde_json::json!(["email_link", "totp"])
    );
    assert_eq!(body["session"]["assurance"], 2);
    assert_eq!(body["recovery_codes"].as_array().unwrap().len(), 10);
    // API-4: a browser gets the token only in its cookie.
    assert!(body.get("session_token").is_none());
    assert!(browser.cookies.contains_key(SESSION_COOKIE));
    assert!(!browser.cookies.contains_key(CHALLENGE_COOKIE));
    assert_eq!(world.ports.store.session_count(user), 1);
    assert_eq!(factor(&world, user), Some(TotpStatus::Active));
    assert_eq!(browser.get(&world, "/v1/session").status(), 200);

    let changes: Vec<SecondFactorChange> = world
        .messages()
        .into_iter()
        .filter_map(|message| match message {
            OutboundEmail::SecondFactorChanged(message) => Some(message.change),
            _ => None,
        })
        .collect();
    assert_eq!(changes, [SecondFactorChange::Added]);

    // The next sign-in asks for the factor, and a recovery code of the response is valid.
    let code = body["recovery_codes"][4].as_str().unwrap();
    let (id, mut browser) = world.pending(user);
    let recovery = serde_json::json!({"method": "recovery_code", "code": code});
    let response = world.verify(&mut browser, id, &recovery);
    assert_eq!(response.status(), 200, "{}", text(&response));
}

#[test]
fn tfa_8_required_for_all_makes_the_enrollment_necessary_and_the_default_changes_nothing() {
    assert!(!TwoFactorConfig::default().required_for_all);
    for required in [false, true] {
        let mut config = TwoFactorConfig::default();
        config.required_for_all = required;
        let world = World::configured(
            TestPorts::new(),
            config,
            |ports| ports.store.clone(),
            |builder| builder,
        );
        let user = world.user(1);
        match world.first_factor(user) {
            SignInOutcome::Complete(_) => assert!(!required),
            SignInOutcome::ChallengeRequired { methods, .. } => {
                assert!(required);
                assert_eq!(methods, [FactorKind::TotpEnrollment]);
            }
            other => panic!("{other:?}"),
        }
        if required {
            enroll(&world, user);
            assert_eq!(world.ports.store.session_count(user), 1);
        }
    }
}

#[test]
fn tfa_8_the_rule_does_not_end_a_session_that_exists() {
    let before = World::new();
    let user = before.user(1);
    let mut browser = before.session_browser(user, 1);
    let after = World::with_ports(before.ports, |builder| builder.feature(STRICT));
    assert_eq!(browser.get(&after, "/v1/session").status(), 200);
}

#[test]
fn tfa_8_a_second_request_gives_a_new_secret_and_the_earlier_secret_stops() {
    let world = strict();
    let user = world.user(1);
    let (id, mut browser) = world.pending(user);
    let first = secret(&world, &mut browser, id);
    let second = secret(&world, &mut browser, id);
    assert_ne!(first, second);
    let response = browser.post(&world, &confirm(id), &answer(&world.code(&first)));
    assert_problem(&response, 401, "invalid_credentials");
    assert_eq!(factor(&world, user), Some(TotpStatus::Pending));
    let response = browser.post(&world, &confirm(id), &answer(&world.code(&second)));
    assert_eq!(response.status(), 200, "{}", text(&response));
}

#[test]
fn tfa_8_api_7_without_the_binding_secret_the_answer_is_not_found() {
    let world = strict();
    let user = world.user(1);
    let (id, mut browser) = world.pending(user);
    let (_, other) = world.pending(world.user(2));
    let unknown = ChallengeId::new(world.now(), [99; 10]).unwrap().to_string();
    for mut stranger in [Browser::default(), other.clone()] {
        let response = stranger.post(&world, &start(id), "{}");
        assert_problem(&response, 404, "not_found");
    }
    for path in [unknown.as_str(), "x"] {
        let path = format!("/v1/challenges/{path}/totp-enrollment");
        assert_problem(&browser.post(&world, &path, "{}"), 404, "not_found");
        let path = format!("{path}/confirm");
        let response = browser.post(&world, &path, &answer("000000"));
        assert_problem(&response, 404, "not_found");
    }
    assert_eq!(factor(&world, user), None);
    let secret = secret(&world, &mut browser, id);
    for mut stranger in [Browser::default(), other] {
        // The wrong requests count no attempt (API-7): there are more than five.
        for _ in 0..6 {
            let response = stranger.post(&world, &confirm(id), &answer(&world.code(&secret)));
            assert_problem(&response, 404, "not_found");
        }
    }
    let response = browser.post(&world, &confirm(id), &answer(&world.code(&secret)));
    assert_eq!(response.status(), 200, "{}", text(&response));
}

/// Asserts that the two routes refuse the challenge `id` with `status` and `code`.
#[track_caller]
fn assert_refused(
    world: &World,
    browser: &mut Browser,
    id: ChallengeId,
    (status, code): (u16, &str),
) {
    assert_problem(&browser.post(world, &start(id), "{}"), status, code);
    let response = browser.post(world, &confirm(id), &answer("000000"));
    assert_problem(&response, status, code);
}

#[test]
fn tfa_8_ses_10_the_routes_accept_only_an_open_challenge_for_an_enrollment() {
    let world = strict();
    // A challenge that waits for the confirmation of the browser.
    let user = world.user(1);
    let cx = Cx::new(&world.auth, Caller::default());
    let outcome = now_or_never(complete_sign_in(&cx, Authenticated::new(user)));
    let SignInOutcome::ChallengeRequired {
        challenge,
        binding,
        methods,
        ..
    } = outcome.unwrap().unwrap()
    else {
        panic!("the sign-in did not ask for a challenge");
    };
    assert_eq!(methods, [FactorKind::DeviceConfirmation]);
    let mut browser = Browser::default();
    let binding = binding.expose_secret().to_owned();
    browser
        .cookies
        .insert(String::from(CHALLENGE_COOKIE), binding);
    assert_refused(&world, &mut browser, challenge, (422, "validation_failed"));
    assert_eq!(factor(&world, user), None);

    // A challenge for a factor that the user has.
    let enrolled = world.user(2);
    let (_, totp, _) = enroll(&world, enrolled);
    let (id, mut browser) = world.pending(enrolled);
    assert_refused(&world, &mut browser, id, (422, "validation_failed"));
    let good = serde_json::json!({"method": "totp", "code": world.code(&totp)});
    assert_eq!(world.verify(&mut browser, id, &good).status(), 200);

    // A challenge that a caller consumed, and a challenge that expired.
    let (id, mut browser) = world.pending(user);
    let claimed = world.ports.store.claim_challenge(id, world.now());
    assert!(now_or_never(claimed).unwrap().unwrap());
    assert_refused(&world, &mut browser, id, (410, "challenge_consumed"));
    let (id, mut browser) = world.pending(user);
    world.advance(Duration::from_mins(15));
    assert_refused(&world, &mut browser, id, (410, "challenge_expired"));
    assert_eq!(factor(&world, user), None);
}

#[test]
fn tfa_8_the_verify_route_refuses_the_enrollment_also_with_a_valid_code() {
    let world = strict();
    let user = world.user(1);
    let (id, mut browser) = world.pending(user);
    let secret = secret(&world, &mut browser, id);
    for method in ["totp_enrollment", "totp"] {
        let body = serde_json::json!({"method": method, "code": world.code(&secret)});
        let response = world.verify(&mut browser, id, &body);
        assert_problem(&response, 422, "validation_failed");
    }
    assert_eq!(world.ports.store.session_count(user), 0);
    assert_eq!(factor(&world, user), Some(TotpStatus::Pending));
}

#[test]
fn tfa_8_a_confirmation_with_no_secret_or_with_an_old_secret_is_refused() {
    let world = strict();
    let user = world.user(1);
    let (id, mut browser) = world.pending(user);
    let response = browser.post(&world, &confirm(id), &answer("000000"));
    assert_problem(&response, 422, "validation_failed");
    // TFA-3: a pending factor expires after 10 minutes, and the challenge after 15 minutes.
    let old = secret(&world, &mut browser, id);
    world.advance(Duration::from_mins(10));
    let response = browser.post(&world, &confirm(id), &answer(&world.code(&old)));
    assert_problem(&response, 422, "validation_failed");
    let new = secret(&world, &mut browser, id);
    let response = browser.post(&world, &confirm(id), &answer(&world.code(&new)));
    assert_eq!(response.status(), 200, "{}", text(&response));
}

#[test]
fn tfa_8_tfa_7_five_examined_codes_end_the_challenge() {
    let world = strict();
    let user = world.user(1);
    let (id, mut browser) = world.pending(user);
    let secret = secret(&world, &mut browser, id);
    let good = world.code(&secret);
    for _ in 0..5 {
        let response = browser.post(&world, &confirm(id), &answer(wrong(&good)));
        assert_problem(&response, 401, "invalid_credentials");
    }
    let response = browser.post(&world, &confirm(id), &answer(&good));
    assert_problem(&response, 410, "challenge_consumed");
    assert_eq!(factor(&world, user), Some(TotpStatus::Pending));
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn tfa_8_tfa_7_the_counter_and_the_lock_of_the_user_apply_to_each_code() {
    let world = strict();
    let user = world.user(1);
    for _ in 0..2 {
        let (id, mut browser) = world.pending(user);
        let secret = secret(&world, &mut browser, id);
        for _ in 0..5 {
            let code = wrong(&world.code(&secret)).to_owned();
            let response = browser.post(&world, &confirm(id), &answer(&code));
            assert_problem(&response, 401, "invalid_credentials");
        }
    }
    let (id, mut browser) = world.pending(user);
    let secret = secret(&world, &mut browser, id);
    let response = browser.post(&world, &confirm(id), &answer(&world.code(&secret)));
    assert_problem(&response, 429, "rate_limited");
    let notices = world.messages();
    let locked = |m: &&OutboundEmail| matches!(m, OutboundEmail::SecondFactorAttempts(_));
    assert_eq!(notices.iter().filter(locked).count(), 1);
    assert_eq!(world.ports.store.session_count(user), 0);
}

/// Sends a confirmation from `browser` through `service`.
fn send(
    service: &AuthService,
    browser: &Browser,
    id: ChallengeId,
    code: &str,
) -> Response<Buffered> {
    let mut request: Request<Buffered> = browser.request(Method::POST, &confirm(id), &answer(code));
    request
        .extensions_mut()
        .insert(PeerAddress(CLIENT.parse().unwrap()));
    now_or_never(service.handle(request)).unwrap()
}

#[test]
fn tfa_8_tfa_7_requests_at_the_same_time_examine_a_maximum_of_five_codes() {
    // The answer to a wrong sixth code shows that the server did not examine it.
    for sixth_is_good in [true, false] {
        let (world, double) = hooked();
        let user = world.user(1);
        let (id, mut browser) = world.pending(user);
        let secret = secret(&world, &mut browser, id);
        let good = world.code(&secret);
        // Five other requests run after the first request read the open challenge.
        let (service, other, code) = (world.service.clone(), browser.clone(), wrong(&good));
        double.after_find(move |_| {
            for _ in 0..5 {
                let response = send(&service, &other, id, code);
                assert_problem(&response, 401, "invalid_credentials");
            }
        });
        let sixth = if sixth_is_good { good.as_str() } else { code };
        let response = browser.post(&world, &confirm(id), &answer(sixth));
        assert_problem(&response, 410, "challenge_consumed");
        assert_eq!(factor(&world, user), Some(TotpStatus::Pending));
    }
}

#[test]
fn tfa_8_tfa_7_the_lock_stops_a_good_code_after_the_window_of_the_counter() {
    let world = strict();
    let user = world.user(1);
    for minutes in [10, 6] {
        let (id, mut browser) = world.pending(user);
        let secret = secret(&world, &mut browser, id);
        for _ in 0..5 {
            let code = wrong(&world.code(&secret)).to_owned();
            let response = browser.post(&world, &confirm(id), &answer(&code));
            assert_problem(&response, 401, "invalid_credentials");
        }
        world.ports.clock.advance(Duration::from_mins(minutes));
    }
    // 16 minutes after the first answer, and 6 minutes after the start of the lock.
    let (id, mut browser) = world.pending(user);
    let secret = secret(&world, &mut browser, id);
    let response = browser.post(&world, &confirm(id), &answer(&world.code(&secret)));
    assert_problem(&response, 429, "rate_limited");
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn tfa_8_arc_6_two_confirmations_at_the_same_time_give_one_session_and_one_set_of_codes() {
    let (world, double) = hooked();
    let user = world.user(1);
    let (id, mut browser) = world.pending(user);
    let secret = secret(&world, &mut browser, id);
    let good = world.code(&secret);
    let winner = Arc::new(Mutex::new(None));
    let (service, other, code, won) = (
        world.service.clone(),
        browser.clone(),
        good.clone(),
        Arc::clone(&winner),
    );
    double.after_find(move |_| *won.lock().unwrap() = Some(send(&service, &other, id, &code)));
    let response = browser.post(&world, &confirm(id), &answer(&good));
    assert_problem(&response, 410, "challenge_consumed");
    let first = winner.lock().unwrap().take().unwrap();
    assert_eq!(first.status(), 200, "{}", text(&first));
    assert_eq!(world.ports.store.session_count(user), 1);
    assert_eq!(recovery_codes(&world, user), 10);
    // The codes of the winner are the codes in the store.
    let code = json(&first)["recovery_codes"][0]
        .as_str()
        .unwrap()
        .to_owned();
    let (id, mut browser) = world.pending(user);
    let body = serde_json::json!({"method": "recovery_code", "code": code});
    assert_eq!(world.verify(&mut browser, id, &body).status(), 200);
}

#[test]
fn tfa_8_the_server_refuses_the_enrollment_after_totp_became_active_in_a_different_session() {
    let world = strict();
    let user = world.user(1);
    let (id, mut browser) = world.pending(user);
    let own = secret(&world, &mut browser, id);
    let (active, _) = world.enrolled(user);
    let sessions = world.ports.store.session_count(user);
    let response = browser.post(&world, &start(id), "{}");
    assert_problem(&response, 409, "already_exists");
    for code in [world.code(&own), world.code(&active)] {
        let response = browser.post(&world, &confirm(id), &answer(&code));
        assert_problem(&response, 409, "already_exists");
    }
    assert_eq!(world.ports.store.session_count(user), sessions);
    // The user signs in again with TOTP.
    let (id, mut browser) = world.pending(user);
    let body = serde_json::json!({"method": "totp", "code": world.code(&active)});
    assert_eq!(world.verify(&mut browser, id, &body).status(), 200);
}

#[test]
fn tfa_8_a_factor_that_became_active_during_the_confirmation_stays_and_gives_no_session() {
    let (world, double) = hooked();
    let user = world.user(1);
    let (id, mut browser) = world.pending(user);
    let secret = secret(&world, &mut browser, id);
    // A different enrollment becomes active after the server read the pending factor.
    double.after_find(|store| {
        let user = pqauth_testkit::fixtures::user_id(1);
        let find = || now_or_never(store.find_totp(user)).unwrap().unwrap();
        let mut row = find().unwrap();
        let at = row.created_at;
        row.enrollment = pqauth_types::EnrollmentId::new(at, [7; 10]).unwrap();
        now_or_never(store.write_pending_totp(&row))
            .unwrap()
            .unwrap();
        let earlier = pqauth_types::Timestamp::from_unix_micros(0).unwrap();
        let activated = store.activate_totp(&row, 1, at, earlier, &[]);
        assert!(now_or_never(activated).unwrap().unwrap());
    });
    let response = browser.post(&world, &confirm(id), &answer(&world.code(&secret)));
    assert_problem(&response, 410, "challenge_consumed");
    assert_eq!(factor(&world, user), Some(TotpStatus::Active));
    assert_eq!(world.ports.store.session_count(user), 0);
}

/// Hooks that stop each sign-in while the flag is `true`.
struct Stops(Arc<AtomicBool>);

impl Hooks for Stops {
    fn sign_in_completing<'a>(
        &'a self,
        _sign_in: &'a SignInCompleting,
    ) -> BoxFuture<'a, Result<HookDecision, HookError>> {
        let stop = self.0.load(Ordering::SeqCst);
        Box::pin(async move {
            if stop {
                Err(HookError)
            } else {
                Ok(HookDecision::Continue(()))
            }
        })
    }
}

#[test]
fn tfa_8_a_failure_before_the_factor_is_active_leaves_no_factor_and_the_user_starts_again() {
    for method in ["find_totp", "activate_totp"] {
        let (world, double) = hooked();
        let user = world.user(1);
        let (id, mut browser) = world.pending(user);
        let secret = secret(&world, &mut browser, id);
        double.fail(method);
        let response = browser.post(&world, &confirm(id), &answer(&world.code(&secret)));
        assert_eq!(response.status(), 500, "{method}: {}", text(&response));
        assert_eq!(factor(&world, user), Some(TotpStatus::Pending));
        assert_eq!(world.ports.store.session_count(user), 0);
        // The store operates again: a new sign-in gives a new enrollment.
        let world = World::with_ports(world.ports, |builder| {
            without_limits(builder).feature(STRICT)
        });
        world.advance(STEP);
        enroll(&world, user);
    }
}

#[test]
fn tfa_8_a_failure_after_the_factor_is_active_lets_the_user_sign_in_with_the_same_authenticator() {
    let stop = Arc::new(AtomicBool::new(false));
    let hooks = Stops(Arc::clone(&stop));
    let world = World::with(|builder| without_limits(builder).feature(STRICT).hooks(hooks));
    let user = world.user(1);
    let (id, mut browser) = world.pending(user);
    let secret = secret(&world, &mut browser, id);
    stop.store(true, Ordering::SeqCst);
    let response = browser.post(&world, &confirm(id), &answer(&world.code(&secret)));
    assert!(response.status().is_server_error(), "{}", text(&response));
    assert!(!text(&response).contains("recovery_codes"));
    assert_eq!(world.ports.store.session_count(user), 0);
    assert_eq!(factor(&world, user), Some(TotpStatus::Active));

    // The authenticator has the secret. Thus the user signs in, and gets new recovery codes.
    stop.store(false, Ordering::SeqCst);
    world.advance(STEP);
    let (id, mut browser) = world.pending(user);
    let body = serde_json::json!({"method": "totp", "code": world.code(&secret)});
    let response = world.verify(&mut browser, id, &body);
    assert_eq!(response.status(), 200, "{}", text(&response));
    let response = browser.post(&world, "/v1/two-factor/recovery-codes", "{}");
    assert_eq!(response.status(), 200, "{}", text(&response));
    assert_eq!(
        json(&response)["recovery_codes"].as_array().unwrap().len(),
        10
    );
}

#[test]
fn tfa_8_ses_11_a_deny_before_the_claim_stops_the_enrollment() {
    let (world, double) = hooked();
    let user = world.user(1);
    let (id, mut browser) = world.pending(user);
    let secret = secret(&world, &mut browser, id);
    let now = world.now();
    double.after_find(move |store| {
        now_or_never(store.deny_email_sign_ins(user, now))
            .unwrap()
            .unwrap();
    });
    let response = browser.post(&world, &confirm(id), &answer(&world.code(&secret)));
    assert_problem(&response, 410, "challenge_consumed");
    assert_eq!(factor(&world, user), Some(TotpStatus::Pending));
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn tfa_8_ses_11_a_deny_during_the_enrollment_removes_the_session_and_the_new_factor() {
    let (world, double) = hooked();
    let user = world.user(1);
    let (id, mut browser) = world.pending(user);
    let secret = secret(&world, &mut browser, id);
    let now = world.now();
    double.after_activate(move |store| {
        now_or_never(store.deny_email_sign_ins(user, now))
            .unwrap()
            .unwrap();
    });
    let response = browser.post(&world, &confirm(id), &answer(&world.code(&secret)));
    assert_problem(&response, 410, "challenge_consumed");
    // A different person can have the secret. The rule makes the user enroll again.
    assert_eq!(factor(&world, user), None);
    assert_eq!(recovery_codes(&world, user), 0);
    assert_eq!(world.ports.store.session_count(user), 0);
    assert!(world.ports.store.devices(user).is_empty());
}

/// Gives the changes of the factor in the messages of the outbox.
fn changes(world: &World) -> Vec<SecondFactorChange> {
    let change = |message| match message {
        OutboundEmail::SecondFactorChanged(message) => Some(message.change),
        _ => None,
    };
    world.messages().into_iter().filter_map(change).collect()
}

/// As [`hooked`], with the hooks [`Stops`]. The flag is `false` at the start.
fn hooked_with_stops() -> (World, Hooked, Arc<AtomicBool>) {
    let stop = Arc::new(AtomicBool::new(false));
    let hooks = Stops(Arc::clone(&stop));
    let double = OnceLock::new();
    let world = World::with_store(
        |ports| {
            double
                .get_or_init(|| Hooked::new(ports.store.clone()))
                .clone()
        },
        |builder| without_limits(builder).feature(STRICT).hooks(hooks),
    );
    (world, double.into_inner().unwrap(), stop)
}

#[test]
fn tfa_8_a_deny_during_a_failed_confirmation_removes_the_factor() {
    let (world, double, stop) = hooked_with_stops();
    let user = world.user(1);
    let (id, mut browser) = world.pending(user);
    let secret = secret(&world, &mut browser, id);
    let now = world.now();
    double.after_activate(move |store| {
        now_or_never(store.deny_email_sign_ins(user, now))
            .unwrap()
            .unwrap();
    });
    // The hook refuses the session after the activation.
    stop.store(true, Ordering::SeqCst);
    let response = browser.post(&world, &confirm(id), &answer(&world.code(&secret)));
    assert_problem(&response, 410, "challenge_consumed");
    assert_eq!(factor(&world, user), None);
    assert_eq!(recovery_codes(&world, user), 0);
    assert_eq!(world.ports.store.session_count(user), 0);
    let expected = [SecondFactorChange::Added, SecondFactorChange::Removed];
    assert_eq!(changes(&world), expected);
}

/// Starts an enrollment of `user` on a known device. Gives the challenge, the device and the
/// browser.
fn pending_on_a_known_device(world: &World, user: UserId) -> (ChallengeId, DeviceId, Browser) {
    // The first enrollment makes the browser known.
    let (mut browser, ..) = enroll(world, user);
    let removed = now_or_never(world.auth.users().remove_factors(user));
    removed.unwrap().unwrap();
    let sessions = world.ports.store.delete_sessions(user, None);
    now_or_never(sessions).unwrap().unwrap();
    let caller = Caller {
        known_device: Some(Secret::new(browser.cookies[DEVICE_COOKIE].clone())),
        ..Caller::default()
    };
    let cx = Cx::new(&world.auth, caller);
    let outcome = now_or_never(complete_sign_in(&cx, Authenticated::new(user)));
    let SignInOutcome::ChallengeRequired {
        challenge,
        binding,
        methods,
        ..
    } = outcome.unwrap().unwrap()
    else {
        panic!("the sign-in did not ask for a challenge");
    };
    assert_eq!(methods, [FactorKind::TotpEnrollment]);
    let binding = binding.expose_secret().to_owned();
    browser
        .cookies
        .insert(String::from(CHALLENGE_COOKIE), binding);
    let row = now_or_never(world.ports.store.find_pending_sign_in(challenge));
    let device = row.unwrap().unwrap().unwrap().1.known_device.unwrap();
    (challenge, device, browser)
}

#[test]
fn tfa_8_ses_11_a_device_that_is_revoked_before_the_confirmation_stops_the_enrollment() {
    let world = strict();
    let user = world.user(1);
    let (id, device, mut browser) = pending_on_a_known_device(&world, user);
    let secret = secret(&world, &mut browser, id);
    let revoked = now_or_never(world.ports.store.delete_device(user, device));
    assert!(revoked.unwrap().unwrap());
    let response = browser.post(&world, &confirm(id), &answer(&world.code(&secret)));
    assert_problem(&response, 404, "not_found");
    assert_eq!(factor(&world, user), Some(TotpStatus::Pending));
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn tfa_8_ses_11_a_device_that_is_revoked_during_the_confirmation_leaves_no_session_and_no_factor() {
    // The revocation comes before the claim of the challenge, or after the activation.
    for after_the_activation in [false, true] {
        let (world, double) = hooked();
        let user = world.user(1);
        let (id, device, mut browser) = pending_on_a_known_device(&world, user);
        let secret = secret(&world, &mut browser, id);
        let revoke = move |store: &pqauth_testkit::MemoryStore| {
            let revoked = now_or_never(store.delete_device(user, device));
            assert!(revoked.unwrap().unwrap());
        };
        if after_the_activation {
            double.after_activate(revoke);
        } else {
            double.after_find(revoke);
        }
        let response = browser.post(&world, &confirm(id), &answer(&world.code(&secret)));
        assert_problem(&response, 410, "challenge_consumed");
        assert_eq!(factor(&world, user), None, "{after_the_activation}");
        assert_eq!(world.ports.store.session_count(user), 0);
    }
}

#[test]
fn tfa_8_ses_11_a_device_that_is_revoked_during_a_failed_confirmation_removes_the_factor() {
    let (world, double, stop) = hooked_with_stops();
    let user = world.user(1);
    let (id, device, mut browser) = pending_on_a_known_device(&world, user);
    let secret = secret(&world, &mut browser, id);
    // The row of the challenge goes away with the device (SES-10).
    double.after_activate(move |store| {
        let revoked = now_or_never(store.delete_device(user, device));
        assert!(revoked.unwrap().unwrap());
    });
    stop.store(true, Ordering::SeqCst);
    let response = browser.post(&world, &confirm(id), &answer(&world.code(&secret)));
    assert_problem(&response, 410, "challenge_consumed");
    assert_eq!(factor(&world, user), None);
    assert_eq!(recovery_codes(&world, user), 0);
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn tfa_8_a_deny_during_the_confirmation_keeps_the_factor_of_a_different_enrollment() {
    let (world, double) = hooked();
    let user = world.user(1);
    let (id, mut browser) = world.pending(user);
    let secret = secret(&world, &mut browser, id);
    let now = world.now();
    // Before the removal, the application removes the factor, and a different enrollment
    // activates a new factor.
    double.after_activate(move |store| {
        now_or_never(store.deny_email_sign_ins(user, now))
            .unwrap()
            .unwrap();
        let mut row = now_or_never(store.find_totp(user))
            .unwrap()
            .unwrap()
            .unwrap();
        let removed = now_or_never(store.remove_factors(user, now));
        assert!(removed.unwrap().unwrap());
        row.enrollment = pqauth_types::EnrollmentId::new(now, [7; 10]).unwrap();
        let code = pqauth_two_factor::store::NewRecoveryCode {
            id: pqauth_types::RecoveryCodeId::new(now, [7; 10]).unwrap(),
            mac: pqauth_crypto::mac::Tag::new(1, [7; 32]),
            created_at: now,
        };
        let imported = now_or_never(store.import_totp(&row, &[code]));
        assert!(imported.unwrap().unwrap());
    });
    let response = browser.post(&world, &confirm(id), &answer(&world.code(&secret)));
    assert_problem(&response, 410, "challenge_consumed");
    assert_eq!(factor(&world, user), Some(TotpStatus::Active));
    assert_eq!(recovery_codes(&world, user), 1);
    assert_eq!(world.ports.store.session_count(user), 0);
    // The server removed no factor. Thus it sends no notice of a removal.
    assert_eq!(changes(&world), [SecondFactorChange::Added]);
}

#[test]
fn tfa_8_the_user_cannot_remove_the_factor_while_the_rule_applies() {
    let world = strict();
    let user = world.user(1);
    let (mut browser, ..) = enroll(&world, user);
    let response = browser.delete(&world, "/v1/two-factor/totp");
    assert_problem(&response, 409, "conflict");
    assert_eq!(factor(&world, user), Some(TotpStatus::Active));
    assert_eq!(recovery_codes(&world, user), 10);

    // An error of the rule also stops the removal.
    let broken = World::with_ports(world.ports, |builder| {
        builder.feature(Rule(Err(ErrorCode::Unavailable)))
    });
    let response = browser.delete(&broken, "/v1/two-factor/totp");
    assert_problem(&response, 503, "unavailable");

    // With no rule, the removal is possible.
    let free = World::with_ports(broken.ports, |builder| builder);
    let response = browser.delete(&free, "/v1/two-factor/totp");
    assert_eq!(response.status(), 204, "{}", text(&response));
}

#[test]
fn tfa_8_tfa_4_after_the_removal_by_the_application_the_user_enrolls_again() {
    let world = strict();
    let user = world.user(1);
    enroll(&world, user);
    now_or_never(world.auth.users().remove_factors(user))
        .unwrap()
        .unwrap();
    assert_eq!(factor(&world, user), None);
    enroll(&world, user);
    assert_eq!(factor(&world, user), Some(TotpStatus::Active));
}

#[test]
fn tfa_8_plt_2_no_event_has_the_secret_or_a_recovery_code() {
    let sink = MemoryEventSink::new();
    let world = World::with(|builder| {
        without_limits(builder)
            .feature(STRICT)
            .event_sink(sink.clone())
    });
    let user = world.user(1);
    let (id, mut browser) = world.pending(user);
    let secret = secret(&world, &mut browser, id);
    let good = world.code(&secret);
    let bad = browser.post(&world, &confirm(id), &answer(wrong(&good)));
    assert_problem(&bad, 401, "invalid_credentials");
    let response = browser.post(&world, &confirm(id), &answer(&good));
    let body = json(&response);
    let events = sink.events();
    let kinds: Vec<&EventKind> = events.iter().map(|event| &event.kind).collect();
    assert!(kinds.contains(&&EventKind::ChallengeFailed(id)));
    assert!(
        kinds
            .iter()
            .any(|kind| matches!(kind, EventKind::SessionCreated(_)))
    );
    let shown = format!("{events:?}{}", serde_json::to_string(&events).unwrap());
    let mails = format!("{:?}", world.messages());
    for code in body["recovery_codes"].as_array().unwrap() {
        let code = code.as_str().unwrap();
        assert!(!shown.contains(code) && !mails.contains(code));
    }
    assert!(!shown.contains(&secret) && !mails.contains(&secret));
}

#[test]
fn tfa_8_pol_8_the_debug_form_of_a_confirmation_does_not_show_the_code() {
    let body = serde_json::json!({ "id": "x", "code": "123456" });
    let input: pqauth_two_factor::enrollment::ConfirmEnrollmentInput =
        serde_json::from_value(body).unwrap();
    let text = format!("{input:?}");
    assert!(text.contains("ConfirmEnrollmentInput"), "{text}");
    assert!(!text.contains("123456"), "{text}");
}
