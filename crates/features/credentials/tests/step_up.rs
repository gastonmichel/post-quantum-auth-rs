//! The step-up with a password over HTTP: `POST /v1/reauthenticate` with the method
//! `password` (SES-5, ARC-7, TFA-7).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use http::{Method, Response};
use pqauth_core::contracts::{
    Authenticated, Contracts, FactorKind, FactorVerifier, GateDecision, SecondFactorStatus,
    SignInGate,
};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::operation::OperationId;
use pqauth_core::ports::{Blocking, BlockingJob, BoxFuture, Clock, Entropy, Spawner, Timer};
use pqauth_core::route::{Requirement, Route};
use pqauth_core::session::{AuthMethod, Session, SessionStore as _, Strength};
use pqauth_core::sessions::require;
use pqauth_core::{AuthError, Caller, Cx, ErrorCode, Runtime};
use pqauth_credentials::store::CredentialStore as _;
use pqauth_crypto::password::Argon2Params;
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_http::{Buffered, PeerAddress};
use pqauth_testkit::{FakeRuntime, MemoryEventSink, now_or_never};
use pqauth_types::{ChallengeId, Secret, UserId};
use world::{Browser, World, json, problem, text};

const PATH: &str = "/v1/reauthenticate";
const SIGN_IN: &str = "/v1/sign-in/password";
const SESSION: &str = "__Host-pqauth.session";
const DEVICE: &str = "__Host-pqauth.device";
const GOOD: &str = "correct horse battery staple";
const WRONG: &str = "a wrong password, but long";
const CODE: &str = "123456";

/// A session is not fresh after this time (SES-5).
const NOT_FRESH: Duration = Duration::from_mins(16);

/// A second factor that each user has. Its verifier accepts the TOTP code [`CODE`].
struct SecondFactor;

impl FactorVerifier for SecondFactor {
    fn kind(&self) -> FactorKind {
        FactorKind::Totp
    }

    fn verify<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
        _challenge: Option<ChallengeId>,
        answer: RawInput<'a>,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        let correct = serde_json::from_slice::<serde_json::Value>(answer.body)
            .is_ok_and(|body| body["code"] == CODE);
        Box::pin(async move {
            correct
                .then_some(())
                .ok_or_else(|| AuthError::new(ErrorCode::InvalidCredentials))
        })
    }
}

impl SignInGate for SecondFactor {
    fn check<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _attempt: &'a Authenticated,
    ) -> BoxFuture<'a, Result<GateDecision, AuthError>> {
        Box::pin(async { Ok(GateDecision::Challenge(vec![FactorKind::Totp])) })
    }
}

impl SecondFactorStatus for SecondFactor {
    fn has_second_factor<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async { Ok(true) })
    }
}

impl Feature for SecondFactor {
    fn id(&self) -> FeatureId {
        FeatureId::Admin
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.factor_verifier(Arc::new(SecondFactor));
        reg.sign_in_gate(Arc::new(SecondFactor));
        reg.second_factor_status(Arc::new(SecondFactor));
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

fn with_second_factor() -> World {
    World::with(|config| config, |builder| builder.feature(SecondFactor))
}

fn answer(password: &str) -> String {
    serde_json::json!({ "method": "password", "password": password }).to_string()
}

/// Sends a POST request from the client address `192.0.2.{n}`, and keeps the cookies. A
/// different address for each request keeps the limit by address out of the test (ARC-7).
fn post_from(
    world: &World,
    n: u8,
    browser: &mut Browser,
    path: &str,
    body: &str,
) -> Response<Buffered> {
    let mut request = browser.request(path, body);
    request
        .extensions_mut()
        .insert(PeerAddress(format!("192.0.2.{n}").parse().unwrap()));
    let response = now_or_never(world.service.handle(request)).unwrap();
    browser.apply(&response);
    response
}

fn step_up_from(world: &World, n: u8, browser: &mut Browser, password: &str) -> Response<Buffered> {
    post_from(world, n, browser, PATH, &answer(password))
}

fn sign_in_from(world: &World, n: u8, email: &str, password: &str) -> Response<Buffered> {
    let body = serde_json::json!({ "email": email, "password": password }).to_string();
    post_from(world, n, &mut Browser::default(), SIGN_IN, &body)
}

fn code(status: u16, code: &str) -> (u16, String) {
    (status, code.to_owned())
}

/// The problem with no request identifier, and the headers with no request identifier.
fn answer_of(response: &Response<Buffered>) -> (serde_json::Value, http::HeaderMap) {
    let mut problem = json(response);
    problem.as_object_mut().unwrap().remove("request_id");
    let mut headers = response.headers().clone();
    headers.remove("x-request-id");
    (problem, headers)
}

/// Gives the result of `requirement` for the session of `browser`.
fn satisfies(world: &World, browser: &Browser, requirement: Requirement) -> bool {
    let caller = Caller {
        credential: Some(Secret::new(browser.cookie(SESSION).unwrap().to_owned())),
        ..Caller::default()
    };
    let cx = now_or_never(Cx::resolve(&world.auth, caller))
        .unwrap()
        .unwrap();
    require(&cx, requirement).is_ok()
}

fn session_of(world: &World, browser: &Browser) -> Option<Session> {
    let token = SecretToken::parse(TokenKind::Session, browser.cookie(SESSION).unwrap()).unwrap();
    let digest = token::digest(&token);
    now_or_never(world.ports.store.find_session(&digest, world.now()))
        .unwrap()
        .unwrap()
        .map(|(session, _)| session)
}

/// Lists the sessions: a route that must have a fresh session (SES-5).
fn list_sessions(world: &World, browser: &Browser) -> Response<Buffered> {
    let mut request = browser.request("/v1/sessions", "");
    *request.method_mut() = Method::GET;
    world.send(request)
}

/// The user 1 with the password [`GOOD`], and a browser with a session that is not fresh.
/// The browser has no known-device token.
fn signed_in(world: &World) -> (UserId, Browser) {
    let user = world.password_user(1, GOOD);
    let browser = world.session_browser(user, 1);
    world.ports.clock.advance(NOT_FRESH);
    // The first request records the use of the session, and it sets the cookie again (SES-2).
    list_sessions(world, &browser);
    (user, browser)
}

fn stored_hash(world: &World, user: UserId) -> String {
    let stored = now_or_never(world.ports.store.find_password(user));
    let stored = stored.unwrap().unwrap().unwrap();
    stored.hash.as_str().to_owned()
}

#[test]
fn ses_5_a_correct_password_makes_the_session_fresh_at_assurance_1_and_rotates_its_token() {
    let world = World::new();
    let (_, mut browser) = signed_in(&world);
    let before = browser.clone();
    let session = session_of(&world, &browser).unwrap();
    let refused = list_sessions(&world, &browser);
    assert_eq!(problem(&refused), code(403, "reauthentication_required"));
    assert_eq!(json(&refused)["methods"], serde_json::json!(["password"]));

    let response = step_up_from(&world, 1, &mut browser, GOOD);
    assert_eq!(response.status(), 200, "{}", text(&response));
    assert_eq!(json(&response)["session"]["id"], session.id.to_string());
    assert_eq!(list_sessions(&world, &browser).status(), 200);
    // SES-5: the admin routes must have a second factor.
    assert!(!satisfies(&world, &browser, Requirement::FreshSecondFactor));
    // SES-3: the earlier token stops at once.
    assert!(session_of(&world, &before).is_none());
    let after = session_of(&world, &browser).unwrap();
    assert_eq!(after.id, session.id);
    assert_eq!((after.assurance, after.fresh_assurance), (1, 1));
    assert_eq!(after.authenticated_at, world.now());
    let methods = world.ports.store.session_methods(after.id);
    let last = methods.last().unwrap();
    assert_eq!(last.method, AuthMethod::Password);
    assert_eq!(last.strength, Strength::Symmetric);
    assert_eq!(last.at, world.now());
    // The step-up does not make the browser a known device (SES-10).
    assert!(browser.cookie(DEVICE).is_none());
}

#[test]
fn ses_5_a_wrong_password_gives_invalid_credentials_and_changes_nothing() {
    let world = World::new();
    let (_, mut browser) = signed_in(&world);
    let before = session_of(&world, &browser);
    let response = step_up_from(&world, 1, &mut browser, WRONG);
    assert_eq!(problem(&response), code(401, "invalid_credentials"));
    assert_eq!(session_of(&world, &browser), before);
    assert!(!satisfies(&world, &browser, Requirement::FreshSession));
}

#[test]
fn ses_5_a_step_up_with_no_session_or_with_no_password_in_the_body_fails() {
    let world = World::new();
    let (_, mut browser) = signed_in(&world);
    let response = step_up_from(&world, 1, &mut Browser::default(), GOOD);
    assert_eq!(problem(&response), code(401, "unauthenticated"));
    for (n, body) in [
        r#"{"method":"password"}"#,
        r#"{"method":"password","password":null}"#,
        r#"{"method":"password","password":7}"#,
        r#"{"method":"email_link"}"#,
        r#"{"password":"correct horse battery staple"}"#,
    ]
    .into_iter()
    .enumerate()
    {
        let n = u8::try_from(n).unwrap() + 10;
        let response = post_from(&world, n, &mut browser, PATH, body);
        assert_eq!(problem(&response), code(422, "validation_failed"), "{body}");
    }
    // These requests have no answer to examine. Thus they count no wrong password.
    assert_eq!(step_up_from(&world, 1, &mut browser, GOOD).status(), 200);
}

#[test]
fn ses_5_a_user_with_a_second_factor_can_use_the_password_for_a_fresh_session_route() {
    let world = with_second_factor();
    let (_, mut browser) = signed_in(&world);
    let refused = list_sessions(&world, &browser);
    let methods = json(&refused)["methods"].clone();
    assert_eq!(methods, serde_json::json!(["password", "totp"]));
    let response = step_up_from(&world, 1, &mut browser, GOOD);
    assert_eq!(response.status(), 200, "{}", text(&response));
    assert_eq!(list_sessions(&world, &browser).status(), 200);
    assert!(!satisfies(&world, &browser, Requirement::FreshSecondFactor));
    // The second factor gives the assurance 2, as before.
    let body = serde_json::json!({ "method": "totp", "code": CODE }).to_string();
    assert_eq!(
        post_from(&world, 1, &mut browser, PATH, &body).status(),
        200
    );
    assert!(satisfies(&world, &browser, Requirement::FreshSecondFactor));
}

#[test]
fn ses_5_tfa_1_a_password_is_never_an_answer_to_a_second_factor_challenge() {
    let world = with_second_factor();
    let user = world.password_user(1, GOOD);
    let mut browser = world.known_browser(user, 1);
    let body = serde_json::json!({ "email": "user1@example.com", "password": GOOD });
    let response = browser.post(&world, SIGN_IN, &body.to_string());
    let challenge = json(&response)["challenge"].clone();
    assert_eq!(challenge["methods"], serde_json::json!(["totp"]));
    let path = format!(
        "/v1/challenges/{}/verify",
        challenge["id"].as_str().unwrap()
    );
    let response = post_from(&world, 1, &mut browser, &path, &answer(GOOD));
    assert_eq!(problem(&response), code(422, "validation_failed"));
    assert!(browser.cookie(SESSION).is_none());
    // A gate gives the kernel a list of `FactorKind` values, and no such value is a password.
    assert!(serde_json::from_str::<FactorKind>("\"password\"").is_err());
    // The challenge stays open for the second factor.
    let body = serde_json::json!({ "method": "totp", "code": CODE }).to_string();
    let response = post_from(&world, 2, &mut browser, &path, &body);
    assert_eq!(json(&response)["status"], "complete", "{}", text(&response));
}

#[test]
fn arc_7_ses_5_a_step_up_and_a_sign_in_share_the_lock_of_the_password() {
    let world = World::new();
    let (user, mut browser) = signed_in(&world);
    for n in 1..=5 {
        let response = step_up_from(&world, n, &mut browser, WRONG);
        assert_eq!(problem(&response), code(401, "invalid_credentials"));
        let response = sign_in_from(&world, n, "user1@example.com", WRONG);
        assert_eq!(problem(&response), code(401, "invalid_credentials"));
    }
    // ARC-7: the window of the identifier limit ends, and the lock stays.
    world.ports.clock.advance(Duration::from_mins(2));
    let sign_in = sign_in_from(&world, 20, "user1@example.com", GOOD);
    let step_up = step_up_from(&world, 21, &mut browser, GOOD);
    assert_eq!(problem(&step_up), code(429, "rate_limited"));
    // A locked identifier gives the answer of a locked sign-in.
    assert_eq!(answer_of(&step_up), answer_of(&sign_in));
    assert!(!satisfies(&world, &browser, Requirement::FreshSession));
    // ARC-7, SES-10: a known browser of the user is exempt, as at a sign-in.
    let known = world.known_browser(user, 1);
    let device = known.cookie(DEVICE).unwrap().to_owned();
    browser.cookies.insert(DEVICE.to_owned(), device);
    let response = step_up_from(&world, 22, &mut browser, GOOD);
    assert_eq!(response.status(), 200, "{}", text(&response));
}

#[test]
fn arc_7_ses_5_a_step_up_and_a_sign_in_share_the_limit_of_the_identifier() {
    let world = World::new();
    let (_, mut browser) = signed_in(&world);
    // Only eight passwords are wrong. Thus the limit refuses the request, and not the lock.
    for n in 1..=4 {
        sign_in_from(&world, n, "USER1@example.com", WRONG);
        step_up_from(&world, n, &mut browser, WRONG);
    }
    for n in 5..=6 {
        assert_eq!(step_up_from(&world, n, &mut browser, GOOD).status(), 200);
    }
    let response = step_up_from(&world, 11, &mut browser, GOOD);
    assert_eq!(problem(&response), code(429, "rate_limited"));
    let response = sign_in_from(&world, 12, "user1@example.com", GOOD);
    assert_eq!(problem(&response), code(429, "rate_limited"));
}

#[test]
fn tfa_7_ses_5_a_wrong_password_does_not_count_on_the_lock_of_the_second_factor() {
    let world = with_second_factor();
    let (_, mut browser) = signed_in(&world);
    for n in 1..=10 {
        step_up_from(&world, n, &mut browser, WRONG);
    }
    world.ports.clock.advance(Duration::from_mins(2));
    let response = step_up_from(&world, 11, &mut browser, GOOD);
    assert_eq!(problem(&response), code(429, "rate_limited"));
    // The notice is the notice of the password lock, and not the notice of TFA-7.
    let messages = world.messages();
    assert!(
        matches!(messages[..], [OutboundEmail::SignInLocked(_)]),
        "{messages:?}"
    );
    let body = serde_json::json!({ "method": "totp", "code": CODE }).to_string();
    let response = post_from(&world, 12, &mut browser, PATH, &body);
    assert_eq!(response.status(), 200, "{}", text(&response));
}

#[test]
fn tfa_7_ses_5_a_locked_second_factor_does_not_stop_the_password() {
    let world = with_second_factor();
    let (_, mut browser) = signed_in(&world);
    let body = serde_json::json!({ "method": "totp", "code": "000000" }).to_string();
    for n in 1..=10 {
        post_from(&world, n, &mut browser, PATH, &body);
    }
    let response = post_from(&world, 11, &mut browser, PATH, &body);
    assert_eq!(problem(&response), code(429, "rate_limited"));
    let response = step_up_from(&world, 12, &mut browser, GOOD);
    assert_eq!(response.status(), 200, "{}", text(&response));
}

#[test]
fn ses_5_ses_11_a_password_that_waits_for_a_reset_gives_the_answer_of_a_wrong_password() {
    let world = World::new();
    let (user, mut browser) = signed_in(&world);
    let wrong = step_up_from(&world, 1, &mut browser, WRONG);
    let lock = world.ports.store.require_password_reset(user, world.now());
    now_or_never(lock).unwrap().unwrap();
    let before = stored_hash(&world, user);
    let waits = step_up_from(&world, 2, &mut browser, GOOD);
    assert_eq!(problem(&waits), code(401, "invalid_credentials"));
    assert_eq!(answer_of(&waits), answer_of(&wrong));
    assert!(!satisfies(&world, &browser, Requirement::FreshSession));
    assert_eq!(stored_hash(&world, user), before);
}

/// A blocking port that counts its jobs.
#[derive(Clone, Default)]
struct CountingBlocking(Arc<AtomicUsize>);

impl Blocking for CountingBlocking {
    fn run(&self, job: BlockingJob) -> BoxFuture<'_, ()> {
        self.0.fetch_add(1, Ordering::SeqCst);
        job();
        Box::pin(async {})
    }
}

struct CountingRuntime {
    inner: FakeRuntime,
    blocking: CountingBlocking,
}

impl Runtime for CountingRuntime {
    fn clock(&self) -> Arc<dyn Clock> {
        self.inner.clock()
    }
    fn timer(&self) -> Arc<dyn Timer> {
        self.inner.timer()
    }
    fn spawner(&self) -> Arc<dyn Spawner> {
        self.inner.spawner()
    }
    fn blocking(&self) -> Arc<dyn Blocking> {
        Arc::new(self.blocking.clone())
    }
    fn entropy(&self) -> Arc<dyn Entropy> {
        self.inner.entropy()
    }
}

#[test]
fn ses_5_cry_9_each_refused_password_costs_one_password_hash() {
    let blocking = CountingBlocking::default();
    let counted = blocking.clone();
    let world = World::with_runtime(move |ports| CountingRuntime {
        inner: ports.runtime(),
        blocking: counted,
    });
    let (user, mut browser) = signed_in(&world);
    let none = world.user(2);
    let mut without = world.session_browser(none, 2);
    let wrong = step_up_from(&world, 1, &mut browser, WRONG);
    assert_eq!(blocking.0.swap(0, Ordering::SeqCst), 1);
    // An account with no password gives the same answer, in the same time.
    let unknown = step_up_from(&world, 2, &mut without, GOOD);
    assert_eq!(blocking.0.swap(0, Ordering::SeqCst), 1);
    assert_eq!(problem(&unknown), code(401, "invalid_credentials"));
    assert_eq!(answer_of(&unknown), answer_of(&wrong));
    let lock = world.ports.store.require_password_reset(user, world.now());
    now_or_never(lock).unwrap().unwrap();
    step_up_from(&world, 3, &mut browser, GOOD);
    assert_eq!(blocking.0.load(Ordering::SeqCst), 1);
}

#[test]
fn ses_5_arc_7_an_account_with_no_password_counts_on_the_lock_too() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = world.session_browser(user, 1);
    for n in 1..=10 {
        let response = step_up_from(&world, n, &mut browser, GOOD);
        assert_eq!(problem(&response), code(401, "invalid_credentials"));
    }
    world.ports.clock.advance(Duration::from_mins(2));
    let response = step_up_from(&world, 11, &mut browser, GOOD);
    assert_eq!(problem(&response), code(429, "rate_limited"));
}

#[test]
fn ses_5_crd_2_a_step_up_hashes_the_password_again_when_the_parameters_increase() {
    let world = World::with(
        |mut config| {
            config.argon2 = Argon2Params {
                memory_kib: 16,
                iterations: 1,
                lanes: 1,
            };
            config
        },
        |builder| builder,
    );
    let (user, mut browser) = signed_in(&world);
    assert!(stored_hash(&world, user).contains("m=8,"));
    // A wrong password writes no hash.
    step_up_from(&world, 1, &mut browser, WRONG);
    assert!(stored_hash(&world, user).contains("m=8,"));
    let response = step_up_from(&world, 2, &mut browser, GOOD);
    assert_eq!(response.status(), 200, "{}", text(&response));
    assert!(stored_hash(&world, user).contains("m=16,"));
    // The password stays the same.
    let response = step_up_from(&world, 3, &mut browser, GOOD);
    assert_eq!(response.status(), 200, "{}", text(&response));
}

#[test]
fn ses_5_crd_2_a_step_up_normalizes_the_password_as_a_sign_in_does() {
    let world = World::new();
    // The stored password has the composed letter, and the request the decomposed letter.
    let user = world.password_user(1, "caf\u{e9} with a long password");
    let mut browser = world.session_browser(user, 1);
    let response = step_up_from(&world, 1, &mut browser, "cafe\u{301} with a long password");
    assert_eq!(response.status(), 200, "{}", text(&response));
}

#[test]
fn ses_5_sto_19_the_session_of_a_deleted_user_gets_no_step_up() {
    let world = World::new();
    let (user, mut browser) = signed_in(&world);
    now_or_never(world.auth.users().delete(user))
        .unwrap()
        .unwrap();
    let response = step_up_from(&world, 1, &mut browser, GOOD);
    assert_eq!(problem(&response), code(401, "unauthenticated"));
}

#[test]
fn ses_5_sto_19_a_deletion_during_the_step_up_gives_no_fresh_session() {
    use pqauth_core::user::UserStore as _;

    let world = World::with_store(|store| {
        world::Hooked::new(store, |store, user| {
            let at = pqauth_types::Timestamp::from_unix_micros(1).unwrap();
            now_or_never(store.delete_user(user, at)).unwrap().unwrap();
        })
    });
    let (user, mut browser) = signed_in(&world);
    let response = step_up_from(&world, 1, &mut browser, GOOD);
    assert_eq!(problem(&response), code(401, "unauthenticated"));
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn ses_5_arc_7_an_account_with_no_address_counts_on_its_user_identifier() {
    let world = World::new();
    let (user, mut browser) = signed_in(&world);
    world.ports.store.insert_user(pqauth_core::user::User {
        id: user,
        email: None,
        email_verified_at: None,
        name: None,
    });
    for n in 1..=10 {
        let response = step_up_from(&world, n, &mut browser, WRONG);
        assert_eq!(problem(&response), code(401, "invalid_credentials"));
    }
    world.ports.clock.advance(Duration::from_mins(2));
    let response = step_up_from(&world, 11, &mut browser, GOOD);
    assert_eq!(problem(&response), code(429, "rate_limited"));
}

#[test]
fn pol_8_plt_2_ses_5_no_response_and_no_event_shows_the_password() {
    use core::fmt::Write as _;

    let events = MemoryEventSink::new();
    let sink = events.clone();
    let world = World::with(|config| config, move |builder| builder.event_sink(sink));
    let (_, mut browser) = signed_in(&world);
    let mut shown = String::new();
    for (n, password) in [(1, WRONG), (2, GOOD)] {
        let response = step_up_from(&world, n, &mut browser, password);
        shown.push_str(&text(&response));
        write!(shown, "{:?}", response.headers()).unwrap();
    }
    // ARC-7: in a new window of the identifier limit, the wrong passwords start the lock.
    world.ports.clock.advance(Duration::from_mins(2));
    for n in 3..=12 {
        step_up_from(&world, n, &mut browser, WRONG);
    }
    write!(shown, "{:?} {:?}", events.events(), world.messages()).unwrap();
    // The events are in the text: the lock has one (ARC-7).
    assert!(shown.contains("SignInLocked"), "{shown}");
    for password in [WRONG, GOOD] {
        assert!(!shown.contains(password), "{shown}");
    }
}
