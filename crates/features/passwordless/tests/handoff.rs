//! The session handoff over HTTP: `POST /v1/handoff` and `POST /v1/handoff/exchange`
//! (PWL-7, SES-12, API-4).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;

use http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE};
use http::{Method, Request, Response};
use pqauth_core::challenge::ChallengeStore as _;
use pqauth_core::contracts::SecondFactorRule;
use pqauth_core::events::{Actor, EventKind, Outcome};
use pqauth_core::hooks::{
    HookDecision, HookError, Hooks, Refusal, SessionCreating, SignInCompleting,
};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::RateClass;
use pqauth_core::session::{
    AuthMethod, MethodRecord, Session, SessionRows, SessionStore as _, Strength,
};
use pqauth_core::user::UserStore as _;
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_http::Buffered;
use pqauth_passwordless::handoff::{ExchangeHandoffInput, StartHandoffOutput};
use pqauth_testkit::{FakeEntropy, MemoryEventSink, now_or_never};
use pqauth_types::{SessionId, Timestamp, UserId};
use serde_json::json;
use world::accounts::{Accounts, Read};
use world::mandatory::Mandatory;
use world::{Browser, World, assert_declared, json, problem};

const START: &str = "/v1/handoff";
const EXCHANGE: &str = "/v1/handoff/exchange";

/// The verifier and the challenge of RFC 7636, appendix B.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

/// The name of the session cookie (API-4).
const SESSION: &str = "__Host-pqauth.session";

const MINUTE: u64 = 60;
const DAY: u64 = 24 * 60 * MINUTE;

fn later(at: Timestamp, seconds: u64) -> Timestamp {
    let micros = i64::try_from(seconds).unwrap() * 1_000_000;
    Timestamp::from_unix_micros(at.unix_micros() + micros).unwrap()
}

/// Sends a request of a client that is not a browser: no `Origin` and no fetch metadata.
fn client(
    world: &World,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: &str,
) -> Response<Buffered> {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(CONTENT_TYPE, "application/json");
    if let Some(token) = token {
        request = request.header(AUTHORIZATION, format!("Bearer {token}"));
    }
    world.send(
        request
            .body(Buffered::from(body.as_bytes().to_vec()))
            .unwrap(),
    )
}

/// A session with one email link, 10 minutes before the time of the clock.
fn email_session(world: &World, user: UserId) -> (Session, Vec<MethodRecord>) {
    let created = Timestamp::from_unix_micros(world.now().unix_micros() - 600_000_000).unwrap();
    let session = Session {
        id: SessionId::new(created, [7; 10]).unwrap(),
        user_id: user,
        created_at: created,
        last_seen_at: world.now(),
        idle_expires_at: later(created, 7 * DAY),
        absolute_expires_at: later(created, 30 * DAY),
        authenticated_at: created,
        assurance: 1,
        fresh_assurance: 1,
        classical: false,
        persistent: true,
        ip: None,
        user_agent: Some(String::from("the source browser")),
    };
    let method = MethodRecord {
        method: AuthMethod::EmailLink,
        strength: Strength::Symmetric,
        at: created,
    };
    (session, vec![method])
}

/// Writes `session` with `methods`, and gives a browser that has its cookie.
fn browser_of(world: &World, session: &Session, methods: &[MethodRecord]) -> Browser {
    let token = token::generate(TokenKind::Session, &FakeEntropy::with_seed(77)).unwrap();
    let rows = SessionRows {
        session: session.clone(),
        token_digest: token::digest(&token),
        methods: methods.to_vec(),
    };
    now_or_never(world.ports.store.create_session(&rows))
        .unwrap()
        .unwrap();
    let mut browser = Browser::default();
    let value = token.expose_secret().to_owned();
    browser.cookies.insert(SESSION.to_owned(), value);
    browser
}

/// The user 1 and a browser with an email session.
fn signed_in(world: &World) -> (UserId, Browser) {
    let user = world.user(1);
    let (session, methods) = email_session(world, user);
    (user, browser_of(world, &session, &methods))
}

fn start(world: &World, browser: &mut Browser) -> Response<Buffered> {
    let body = json!({ "code_challenge": CHALLENGE }).to_string();
    browser.post(world, START, &body)
}

/// Asks for a code from `browser`, and gives the code.
fn code(world: &World, browser: &mut Browser) -> String {
    let response = start(world, browser);
    assert_eq!(response.status(), 200, "{}", json(&response));
    json(&response)["code"].as_str().unwrap().to_owned()
}

fn exchange_body(code: &str, verifier: &str) -> serde_json::Value {
    json!({ "code": code, "code_verifier": verifier, "token_transport": "body" })
}

/// Exchanges `code` as a bearer client.
fn exchange(world: &World, code: &str, verifier: &str) -> Response<Buffered> {
    let body = exchange_body(code, verifier).to_string();
    client(world, Method::POST, EXCHANGE, None, &body)
}

/// Gives the stored session of a successful exchange, and its token.
fn exchanged(world: &World, response: &Response<Buffered>) -> (Session, String) {
    assert_eq!(response.status(), 200, "{}", json(response));
    let token = json(response)["session_token"].as_str().unwrap().to_owned();
    (session_of(world, &token), token)
}

fn session_of(world: &World, token: &str) -> Session {
    let token = SecretToken::parse(TokenKind::Session, token).unwrap();
    let digest = token::digest(&token);
    now_or_never(world.ports.store.find_session(&digest, world.now()))
        .unwrap()
        .unwrap()
        .unwrap()
        .0
}

fn refused() -> (u16, String) {
    (401, String::from("invalid_token"))
}

#[test]
fn pwl_7_a_session_gets_a_code_of_256_bits_that_is_valid_for_60_seconds() {
    let world = World::new();
    let (user, mut browser) = signed_in(&world);
    let response = start(&world, &mut browser);
    assert_eq!(response.status(), 200, "{}", json(&response));
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    let output = json(&response);
    let code = SecretToken::parse(TokenKind::OneTime, output["code"].as_str().unwrap()).unwrap();
    let challenges = world.ports.store.challenges();
    assert_eq!(challenges.len(), 1);
    assert_eq!(challenges[0].user_id, Some(user));
    assert_eq!(challenges[0].expires_at, later(world.now(), 60));
    assert_eq!(output["expires_at"], challenges[0].expires_at.to_string());
    // CRY-5: the store has only the digest of the code.
    assert_eq!(
        challenges[0].secret_digest.unwrap().as_bytes(),
        token::digest(&code).as_bytes()
    );
}

#[test]
fn pwl_7_a_bearer_client_changes_the_code_into_a_session_of_its_own() {
    let world = World::new();
    let (user, mut browser) = signed_in(&world);
    let source = session_of(&world, browser.cookie(SESSION).unwrap());
    let code = code(&world, &mut browser);
    let response = exchange(&world, &code, VERIFIER);
    let (session, token) = exchanged(&world, &response);
    let output = json(&response);
    assert_eq!(output["status"], "complete");
    assert_eq!(output["user"]["id"], user.to_string());
    assert_eq!(output["session"]["id"], session.id.to_string());
    assert_eq!(
        output["session"]["methods"],
        json!(["email_link", "handoff"])
    );
    assert_eq!(session.user_id, user);
    assert_ne!(session.id, source.id);
    assert!(response.headers().get("set-cookie").is_none());

    // The bearer client calls a route with a session.
    let current = client(&world, Method::GET, "/v1/session", Some(&token), "");
    assert_eq!(current.status(), 200, "{}", json(&current));
    assert_eq!(json(&current)["user"]["id"], user.to_string());

    // The two sessions are independent.
    let deleted = now_or_never(world.ports.store.delete_session(user, source.id)).unwrap();
    assert_eq!(deleted, Ok(true));
    let current = client(&world, Method::GET, "/v1/session", Some(&token), "");
    assert_eq!(current.status(), 200, "{}", json(&current));
}

#[test]
fn pwl_7_api_4_a_browser_gets_the_session_in_a_cookie_and_is_not_a_known_device() {
    let world = World::new();
    let (user, mut browser) = signed_in(&world);
    let code = code(&world, &mut browser);
    let mut receiver = Browser::default();
    let body = json!({ "code": code, "code_verifier": VERIFIER }).to_string();
    let response = receiver.post(&world, EXCHANGE, &body);
    assert_eq!(response.status(), 200, "{}", json(&response));
    assert!(json(&response).get("session_token").is_none());
    let session = session_of(&world, receiver.cookie(SESSION).unwrap());
    assert_eq!(session.user_id, user);
    assert_eq!(receiver.cookies.len(), 1, "{:?}", receiver.cookies);
    assert!(world.ports.store.devices(user).is_empty());
}

#[test]
fn pwl_7_ses_4_the_new_session_copies_the_strength_and_the_limits_of_the_source() {
    let world = World::new();
    let user = world.user(1);
    let (base, _) = email_session(&world, user);
    let source = Session {
        assurance: 2,
        fresh_assurance: 2,
        classical: true,
        persistent: false,
        ..base
    };
    let record = |method, strength| MethodRecord {
        method,
        strength,
        at: source.created_at,
    };
    let methods = [
        record(AuthMethod::Provider, Strength::Classical),
        record(AuthMethod::Totp, Strength::Symmetric),
    ];
    let mut browser = browser_of(&world, &source, &methods);
    let code = code(&world, &mut browser);
    world.ports.clock.advance(Duration::from_secs(5));
    let (session, _) = exchanged(&world, &exchange(&world, &code, VERIFIER));

    assert_eq!(session.created_at, world.now());
    assert_eq!(session.absolute_expires_at, source.absolute_expires_at);
    // SES-2: a session without persistence has an idle timeout of 24 hours.
    assert_eq!(session.idle_expires_at, later(world.now(), DAY));
    assert!(!session.persistent);
    assert!(session.classical);
    assert_eq!(session.assurance, 2);
    let handoff = MethodRecord {
        method: AuthMethod::Handoff,
        strength: Strength::Symmetric,
        at: world.now(),
    };
    let stored = world.ports.store.session_methods(session.id);
    assert_eq!(stored, [methods[0], methods[1], handoff]);
    // The user agent and the address are those of the receiver.
    assert_eq!(session.user_agent, None);
    assert_eq!(session.ip, Some(world::CLIENT.parse().unwrap()));
}

#[test]
fn pwl_7_ses_2_the_new_session_cannot_last_longer_than_the_source() {
    let world = World::new();
    let user = world.user(1);
    let (base, methods) = email_session(&world, user);
    let end = later(world.now(), 3600);
    let source = Session {
        idle_expires_at: end,
        absolute_expires_at: end,
        ..base
    };
    let mut browser = browser_of(&world, &source, &methods);
    let code = code(&world, &mut browser);
    let response = exchange(&world, &code, VERIFIER);
    let (session, token) = exchanged(&world, &response);
    assert_eq!(session.absolute_expires_at, end);
    assert_eq!(session.idle_expires_at, end);
    assert_eq!(json(&response)["session"]["expires_at"], end.to_string());
    world.ports.clock.advance(Duration::from_secs(3600));
    let body = json!({ "code_challenge": CHALLENGE }).to_string();
    let response = client(&world, Method::POST, START, Some(&token), &body);
    assert_eq!(problem(&response), (401, String::from("unauthenticated")));
}

#[test]
fn pwl_7_ses_5_the_new_session_is_not_fresh_also_after_a_step_up_of_the_source() {
    // The setting gives the longest possible time, and the session is still not fresh.
    let world = World::with(
        |config| config,
        |builder| {
            let mut config = pqauth_core::session::SessionConfig::default();
            config.fresh_for = Duration::from_secs(365 * DAY);
            builder.sessions(config)
        },
    );
    let user = world.user(1);
    let (base, methods) = email_session(&world, user);
    let source = Session {
        authenticated_at: world.now(),
        assurance: 2,
        fresh_assurance: 2,
        ..base
    };
    let mut browser = browser_of(&world, &source, &methods);
    let code = code(&world, &mut browser);
    let (session, token) = exchanged(&world, &exchange(&world, &code, VERIFIER));
    assert_eq!(session.fresh_assurance, 1);
    // `GET /v1/sessions` must have a fresh session.
    let list = client(&world, Method::GET, "/v1/sessions", Some(&token), "");
    assert_eq!(
        problem(&list),
        (403, String::from("reauthentication_required"))
    );
}

/// The fake clock is in 2026. Thus 100 years after the Unix epoch is in the future.
#[test]
fn pwl_7_ses_5_the_new_session_is_not_fresh_with_a_fresh_for_of_100_years() {
    let world = World::with(
        |config| config,
        |builder| {
            let mut config = pqauth_core::session::SessionConfig::default();
            config.fresh_for = Duration::from_secs(100 * 365 * DAY);
            builder.sessions(config)
        },
    );
    let (_, mut browser) = signed_in(&world);
    let code = code(&world, &mut browser);
    let (_, token) = exchanged(&world, &exchange(&world, &code, VERIFIER));
    let list = client(&world, Method::GET, "/v1/sessions", Some(&token), "");
    assert_eq!(
        problem(&list),
        (403, String::from("reauthentication_required"))
    );
    // The source session has a proof. Thus the setting makes it fresh.
    let source = browser.cookie(SESSION).unwrap();
    let list = client(&world, Method::GET, "/v1/sessions", Some(source), "");
    assert_eq!(list.status(), 200, "{}", json(&list));
}

#[test]
fn pwl_7_a_handoff_of_a_handed_off_session_keeps_one_handoff_method() {
    let world = World::new();
    let (_, mut browser) = signed_in(&world);
    let first = code(&world, &mut browser);
    let (_, token) = exchanged(&world, &exchange(&world, &first, VERIFIER));
    world.ports.clock.advance(Duration::from_secs(5));
    let body = json!({ "code_challenge": CHALLENGE }).to_string();
    let response = client(&world, Method::POST, START, Some(&token), &body);
    assert_eq!(response.status(), 200, "{}", json(&response));
    let second = json(&response)["code"].as_str().unwrap().to_owned();
    let (session, _) = exchanged(&world, &exchange(&world, &second, VERIFIER));
    let methods = world.ports.store.session_methods(session.id);
    let names: Vec<_> = methods.iter().map(|record| record.method).collect();
    assert_eq!(names, [AuthMethod::EmailLink, AuthMethod::Handoff]);
    assert_eq!(methods[1].at, world.now());
}

#[test]
fn pwl_7_a_code_works_one_time() {
    let world = World::new();
    let (user, mut browser) = signed_in(&world);
    let code = code(&world, &mut browser);
    exchanged(&world, &exchange(&world, &code, VERIFIER));
    assert_eq!(problem(&exchange(&world, &code, VERIFIER)), refused());
    assert_eq!(world.ports.store.session_count(user), 2);
}

#[test]
fn pwl_7_a_wrong_verifier_closes_the_code() {
    let world = World::new();
    let (user, mut browser) = signed_in(&world);
    let code = code(&world, &mut browser);
    let wrong = "a".repeat(43);
    assert_eq!(problem(&exchange(&world, &code, &wrong)), refused());
    assert_eq!(problem(&exchange(&world, &code, VERIFIER)), refused());
    assert_eq!(world.ports.store.session_count(user), 1);
}

#[test]
fn pwl_7_an_unknown_an_expired_and_a_malformed_code_give_the_same_answer() {
    let world = World::new();
    let (_, mut browser) = signed_in(&world);
    let expired = code(&world, &mut browser);
    world.ports.clock.advance(Duration::from_secs(60));
    let unknown = "pqc_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let strip = |response: &Response<Buffered>| {
        assert_eq!(problem(response), refused());
        let mut value = json(response);
        value.as_object_mut().unwrap().remove("request_id");
        value
    };
    let first = strip(&exchange(&world, &expired, VERIFIER));
    assert_eq!(strip(&exchange(&world, unknown, VERIFIER)), first);
    assert_eq!(strip(&exchange(&world, "not a code", VERIFIER)), first);
}

#[test]
fn pwl_7_a_new_code_replaces_the_earlier_code() {
    let world = World::new();
    let (_, mut browser) = signed_in(&world);
    let first = code(&world, &mut browser);
    let second = code(&world, &mut browser);
    assert_eq!(problem(&exchange(&world, &first, VERIFIER)), refused());
    exchanged(&world, &exchange(&world, &second, VERIFIER));
}

#[test]
fn pwl_7_a_revoked_source_and_a_deleted_user_stop_the_exchange() {
    let world = World::new();
    let (user, mut browser) = signed_in(&world);
    let source = session_of(&world, browser.cookie(SESSION).unwrap());
    let revoked = code(&world, &mut browser);
    let deleted = now_or_never(world.ports.store.delete_session(user, source.id)).unwrap();
    assert_eq!(deleted, Ok(true));
    assert_eq!(problem(&exchange(&world, &revoked, VERIFIER)), refused());

    let world = World::new();
    let (user, mut browser) = signed_in(&world);
    let code = code(&world, &mut browser);
    let deleted = now_or_never(world.ports.store.delete_user(user, world.now())).unwrap();
    assert_eq!(deleted, Ok(true));
    assert_eq!(problem(&exchange(&world, &code, VERIFIER)), refused());
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn pwl_7_a_source_that_expires_before_the_exchange_stops_it() {
    let world = World::new();
    let user = world.user(1);
    let (base, methods) = email_session(&world, user);
    let source = Session {
        idle_expires_at: later(world.now(), 30),
        ..base
    };
    let mut browser = browser_of(&world, &source, &methods);
    let code = code(&world, &mut browser);
    world.ports.clock.advance(Duration::from_secs(30));
    assert_eq!(problem(&exchange(&world, &code, VERIFIER)), refused());
}

#[test]
fn pwl_7_the_challenge_must_be_43_characters_of_base64url() {
    let world = World::new();
    let (_, mut browser) = signed_in(&world);
    let invalid = (422, String::from("validation_failed"));
    for challenge in [
        String::new(),
        CHALLENGE[..42].to_owned(),
        format!("{CHALLENGE}A"),
        format!("{CHALLENGE}="),
        // The standard alphabet of base64 is not base64url.
        CHALLENGE.replace('-', "+"),
        // The two last bits of 43 characters are not a part of the 32 bytes.
        format!("{}N", &CHALLENGE[..42]),
        VERIFIER.replace('d', "~"),
    ] {
        let body = json!({ "code_challenge": challenge }).to_string();
        let response = browser.post(&world, START, &body);
        assert_eq!(problem(&response), invalid, "{challenge:?}");
    }
    assert_eq!(problem(&browser.post(&world, START, "{}")), invalid);
    assert!(world.ports.store.challenges().is_empty());
}

#[test]
fn pwl_7_a_verifier_with_a_wrong_format_is_refused_and_keeps_the_code() {
    let world = World::new();
    let (_, mut browser) = signed_in(&world);
    let code = code(&world, &mut browser);
    let invalid = (422, String::from("validation_failed"));
    for verifier in [
        String::new(),
        "a".repeat(42),
        "a".repeat(129),
        format!("{} ", "a".repeat(43)),
        format!("{}+", "a".repeat(43)),
        "é".repeat(43),
    ] {
        let response = exchange(&world, &code, &verifier);
        assert_eq!(problem(&response), invalid, "{verifier:?}");
    }
    exchanged(&world, &exchange(&world, &code, VERIFIER));
}

#[test]
fn pwl_7_a_verifier_can_have_128_characters_of_the_complete_alphabet() {
    let world = World::new();
    let (_, mut browser) = signed_in(&world);
    let verifier = format!("{}-._~", "aZ09".repeat(31));
    assert_eq!(verifier.len(), 128);
    let digest = pqauth_crypto::digest::pkce_s256(&verifier);
    let body = json!({ "code_challenge": pqauth_codec::base64url::encode(&digest) });
    let response = browser.post(&world, START, &body.to_string());
    assert_eq!(response.status(), 200, "{}", json(&response));
    let code = json(&response)["code"].as_str().unwrap().to_owned();
    exchanged(&world, &exchange(&world, &code, &verifier));
}

#[test]
fn pwl_7_api_10_each_route_declares_its_errors_and_has_the_rate_class_token() {
    let world = World::new();
    let (_, mut browser) = signed_in(&world);
    let anonymous = start(&world, &mut Browser::default());
    assert_eq!(problem(&anonymous), (401, String::from("unauthenticated")));
    let problems = [
        problem(&anonymous),
        problem(&browser.post(&world, START, "{}")),
    ];
    assert_declared(&world, START, &problems);
    let problems = [
        problem(&exchange(&world, "x", VERIFIER)),
        problem(&exchange(&world, "x", "x")),
    ];
    assert_declared(&world, EXCHANGE, &problems);
    for path in [START, EXCHANGE] {
        let mut routes = world.auth.routes();
        let route = routes.find(|route| route.path == path).unwrap();
        assert_eq!(route.rate_class, RateClass::Token, "{path}");
        assert!(world::declared(&world, path).contains(&"rate_limited"));
    }
}

#[test]
fn pwl_7_plt_2_the_events_tell_each_step_and_show_no_secret() {
    let sink = MemoryEventSink::new();
    let events = sink.clone();
    let world = World::with(|config| config, |builder| builder.event_sink(events));
    let (user, mut browser) = signed_in(&world);
    let failed = code(&world, &mut browser);
    let wrong = "b".repeat(43);
    exchange(&world, &failed, &wrong);
    let spent = code(&world, &mut browser);
    let response = exchange(&world, &spent, VERIFIER);
    let (session, token) = exchanged(&world, &response);

    let challenges: Vec<_> = sink
        .events()
        .iter()
        .filter_map(|event| match event.kind {
            EventKind::ChallengeIssued(id) => Some(id),
            _ => None,
        })
        .collect();
    let found: Vec<_> = sink
        .events()
        .into_iter()
        .map(|event| {
            assert_eq!(event.subject, Some(user.into()));
            assert_eq!(event.method, Some(AuthMethod::Handoff));
            (event.kind, event.outcome, event.actor)
        })
        .collect();
    assert_eq!(
        found,
        [
            (
                EventKind::ChallengeIssued(challenges[0]),
                Outcome::Success,
                Actor::User(user)
            ),
            (
                EventKind::ChallengeFailed(challenges[0]),
                Outcome::Failure,
                Actor::Anonymous
            ),
            (
                EventKind::ChallengeIssued(challenges[1]),
                Outcome::Success,
                Actor::User(user)
            ),
            (
                EventKind::SessionCreated(session.id),
                Outcome::Success,
                Actor::User(user)
            ),
        ]
    );
    let text = format!(
        "{:?}{}",
        sink.events(),
        serde_json::to_string(&sink.events()).unwrap()
    );
    for secret in [&failed, &spent, &token, &wrong, VERIFIER, CHALLENGE] {
        assert!(!text.contains(secret), "{secret}");
    }
}

#[test]
fn pwl_7_the_debug_forms_show_no_code_and_no_verifier() {
    let body = exchange_body("pqc_secret-code", VERIFIER);
    let input: ExchangeHandoffInput = serde_json::from_value(body).unwrap();
    let text = format!("{input:?}");
    assert!(
        !text.contains("secret-code") && !text.contains(VERIFIER),
        "{text}"
    );
    let output = StartHandoffOutput {
        code: String::from("pqc_secret-code"),
        expires_at: Timestamp::from_unix_micros(0).unwrap(),
    };
    let text = format!("{output:?}");
    assert!(!text.contains("secret-code"), "{text}");
}

/// The answer of the hook for a new session.
#[derive(Clone, Copy)]
enum Answer {
    Continue,
    Refuse,
    Fail,
}

/// Refuses each sign-in, and gives the answer for each session. The handoff is not a sign-in.
///
/// The two refusals have different codes. Thus the code shows the hook that ran.
struct SessionHook(Answer);

impl Hooks for SessionHook {
    fn sign_in_completing<'a>(
        &'a self,
        _: &'a SignInCompleting,
    ) -> BoxFuture<'a, Result<HookDecision, HookError>> {
        Box::pin(async {
            Ok(HookDecision::Refuse(Refusal::AccountDisabled(
                "No sign-in.".into(),
            )))
        })
    }

    fn session_creating<'a>(
        &'a self,
        session: &'a SessionCreating,
    ) -> BoxFuture<'a, Result<HookDecision, HookError>> {
        assert_eq!(
            session.methods,
            [AuthMethod::EmailLink, AuthMethod::Handoff]
        );
        let answer = self.0;
        Box::pin(async move {
            match answer {
                Answer::Continue => Ok(HookDecision::Continue(())),
                Answer::Refuse => Ok(HookDecision::Refuse(Refusal::PermissionDenied(
                    "No session.".into(),
                ))),
                Answer::Fail => Err(HookError),
            }
        })
    }
}

#[test]
fn pwl_7_arc_8_the_session_hook_can_stop_the_exchange_and_the_code_is_closed() {
    for (answer, expected) in [
        (Answer::Refuse, (403, String::from("permission_denied"))),
        (Answer::Fail, (503, String::from("hook_unavailable"))),
    ] {
        let world = World::with(
            |config| config,
            |builder| builder.hooks(SessionHook(answer)),
        );
        let (user, mut browser) = signed_in(&world);
        let code = code(&world, &mut browser);
        assert_eq!(problem(&exchange(&world, &code, VERIFIER)), expected);
        assert_eq!(problem(&exchange(&world, &code, VERIFIER)), refused());
        assert_eq!(world.ports.store.session_count(user), 1);
        // API-10: the route declares the failure of a hook.
        assert!(world::declared(&world, EXCHANGE).contains(&"hook_unavailable"));
    }
}

#[test]
fn pwl_7_arc_8_the_sign_in_hook_does_not_run_again() {
    let world = World::with(
        |config| config,
        |builder| builder.hooks(SessionHook(Answer::Continue)),
    );
    let (_, mut browser) = signed_in(&world);
    let code = code(&world, &mut browser);
    exchanged(&world, &exchange(&world, &code, VERIFIER));
}

/// The place between the read of the code and the batch of the exchange.
fn interrupted(
    step: impl FnOnce(&pqauth_testkit::TestPorts) + Send + 'static,
) -> (World, world::hooked::Steps) {
    let steps = world::hooked::Steps::default();
    let placed = steps.clone();
    let world = World::with_store(
        |config| config,
        |builder| builder,
        |ports| world::hooked::Hooked {
            inner: ports.store.clone(),
            steps: placed,
        },
    );
    let ports = world.ports.clone();
    *steps.after_find.lock().unwrap() = Some(Box::new(move || step(&ports)));
    (world, steps)
}

#[test]
fn pwl_7_a_revocation_between_the_read_and_the_batch_stops_the_exchange() {
    let user = pqauth_testkit::fixtures::user_id(1);
    let (world, _steps) = interrupted(move |ports| {
        let deleted = now_or_never(ports.store.delete_sessions(user, None)).unwrap();
        assert_eq!(deleted.unwrap().len(), 1);
    });
    let (_, mut browser) = signed_in(&world);
    let code = code(&world, &mut browser);
    assert_eq!(problem(&exchange(&world, &code, VERIFIER)), refused());
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn pwl_7_the_batch_reads_the_clock_again() {
    let (world, _steps) = interrupted(|ports| ports.clock.advance(Duration::from_secs(60)));
    let (user, mut browser) = signed_in(&world);
    let code = code(&world, &mut browser);
    assert_eq!(problem(&exchange(&world, &code, VERIFIER)), refused());
    assert_eq!(world.ports.store.session_count(user), 1);
}

#[test]
fn pwl_7_a_claim_between_the_read_and_the_batch_stops_the_exchange() {
    let (world, _steps) = interrupted(|ports| {
        let id = ports.store.challenges()[0].id;
        let micros = pqauth_core::ports::Clock::now(&ports.clock).as_micros();
        let now = Timestamp::from_unix_micros(i64::try_from(micros).unwrap()).unwrap();
        let claimed = now_or_never(ports.store.claim_challenge(id, now)).unwrap();
        assert_eq!(claimed, Ok(true));
    });
    let (user, mut browser) = signed_in(&world);
    let code = code(&world, &mut browser);
    assert_eq!(problem(&exchange(&world, &code, VERIFIER)), refused());
    assert_eq!(world.ports.store.session_count(user), 1);
}

/// SES-10, SES-12, PWL-7: a bearer client cannot sign in with a password. The browser signs
/// in with the password and the device confirmation, and the bearer client gets a session
/// from the handoff.
#[test]
fn ses_12_scenario_a_password_sign_in_in_the_browser_gives_a_session_to_a_bearer_client() {
    use pqauth_credentials::store::{CredentialStore as _, StoredPassword};
    use pqauth_credentials::{Credentials, CredentialsConfig};
    use pqauth_crypto::password::{self, Argon2Params};

    const PASSWORD: &str = "correct horse battery staple";
    const SIGN_IN: &str = "/v1/sign-in/password";
    let argon2 = Argon2Params {
        memory_kib: 8,
        iterations: 1,
        lanes: 1,
    };
    let ports = pqauth_testkit::TestPorts::new();
    let store = ports.store.clone();
    let world = World::on_ports(
        ports,
        |config| config,
        |builder| {
            let mut config = CredentialsConfig::default();
            config.argon2 = argon2;
            builder
                .no_breach_check()
                .feature(Credentials::new(config, store))
        },
        |ports| ports.store.clone(),
    );
    let user = world.user(1);
    let secret = pqauth_types::Secret::new(PASSWORD.to_owned());
    let stored = StoredPassword {
        hash: password::hash(&argon2, &secret, None, &world.ports.entropy()).unwrap(),
        pepper_version: None,
        reset_required_at: None,
        updated_at: world.now(),
    };
    now_or_never(world.ports.store.create_password(user, &stored))
        .unwrap()
        .unwrap();
    let credentials = json!({ "email": "user1@example.com", "password": PASSWORD });

    // SES-12: the direct password sign-in of the bearer client names the handoff.
    let mut direct = credentials.clone();
    direct["token_transport"] = json!("body");
    let response = client(&world, Method::POST, SIGN_IN, None, &direct.to_string());
    assert_eq!(problem(&response).1, "handoff_required");

    // SES-10: the browser confirms the device with the link of the message.
    let mut browser = Browser::default();
    let response = browser.post(&world, SIGN_IN, &credentials.to_string());
    assert_eq!(json(&response)["status"], "challenge_required");
    let messages = world.messages();
    let Some(pqauth_core::mail::OutboundEmail::DeviceConfirmation(message)) = messages.last()
    else {
        panic!("no device confirmation: {messages:?}");
    };
    let query = message.link.split_once('?').unwrap().1;
    let value = |name: &str| {
        let mut pairs = query.split('&').filter_map(|pair| pair.split_once('='));
        pairs.find(|(key, _)| *key == name).unwrap().1.to_owned()
    };
    let path = format!("/v1/challenges/{}/verify", value("challenge"));
    let answer = json!({ "method": "device_confirmation", "token": value("token") });
    let response = browser.post(&world, &path, &answer.to_string());
    assert_eq!(json(&response)["status"], "complete", "{}", json(&response));

    let code = code(&world, &mut browser);
    let response = exchange(&world, &code, VERIFIER);
    let (_, token) = exchanged(&world, &response);
    assert_eq!(
        json(&response)["session"]["methods"],
        json!(["password", "handoff"])
    );
    let current = client(&world, Method::GET, "/v1/session", Some(&token), "");
    assert_eq!(current.status(), 200, "{}", json(&current));
    assert_eq!(json(&current)["user"]["id"], user.to_string());
    // A route that must have a session accepts the token.
    let body = json!({ "code_challenge": CHALLENGE }).to_string();
    let response = client(&world, Method::POST, START, Some(&token), &body);
    assert_eq!(response.status(), 200, "{}", json(&response));
    let response = client(&world, Method::POST, START, None, &body);
    assert_eq!(problem(&response), (401, String::from("unauthenticated")));
}

/// SES-5: a session of a handoff is never fresh. A step-up with the password makes it fresh.
#[test]
fn ses_5_pwl_7_a_handoff_session_becomes_fresh_with_a_password() {
    use pqauth_credentials::store::{CredentialStore as _, StoredPassword};
    use pqauth_credentials::{Credentials, CredentialsConfig};
    use pqauth_crypto::password::{self, Argon2Params};

    const PASSWORD: &str = "correct horse battery staple";
    let argon2 = Argon2Params {
        memory_kib: 8,
        iterations: 1,
        lanes: 1,
    };
    let ports = pqauth_testkit::TestPorts::new();
    let store = ports.store.clone();
    let world = World::on_ports(
        ports,
        |config| config,
        |builder| {
            let mut config = CredentialsConfig::default();
            config.argon2 = argon2;
            builder
                .no_breach_check()
                .feature(Credentials::new(config, store))
        },
        |ports| ports.store.clone(),
    );
    let (user, mut browser) = signed_in(&world);
    let secret = pqauth_types::Secret::new(PASSWORD.to_owned());
    let stored = StoredPassword {
        hash: password::hash(&argon2, &secret, None, &world.ports.entropy()).unwrap(),
        pepper_version: None,
        reset_required_at: None,
        updated_at: world.now(),
    };
    now_or_never(world.ports.store.create_password(user, &stored))
        .unwrap()
        .unwrap();
    let code = code(&world, &mut browser);
    let (_, token) = exchanged(&world, &exchange(&world, &code, VERIFIER));
    let list = |token: &str| client(&world, Method::GET, "/v1/sessions", Some(token), "");
    let refused = list(&token);
    assert_eq!(problem(&refused).1, "reauthentication_required");
    assert_eq!(json(&refused)["methods"], json!(["password"]));

    let body = json!({ "method": "password", "password": PASSWORD, "token_transport": "body" })
        .to_string();
    let response = client(
        &world,
        Method::POST,
        "/v1/reauthenticate",
        Some(&token),
        &body,
    );
    assert_eq!(response.status(), 200, "{}", json(&response));
    let fresh = json(&response)["session_token"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(list(&fresh).status(), 200);
    assert_eq!(list(&token).status(), 401);
    assert_eq!(session_of(&world, &fresh).fresh_assurance, 1);
}

#[test]
fn tfa_8_a_handoff_gives_no_session_to_a_user_who_must_enroll() {
    for rule in [
        SecondFactorRule::Necessary,
        SecondFactorRule::NecessaryNotMailbox,
    ] {
        let world = World::with(|config| config, |builder| builder.feature(Mandatory(rule)));
        // The session of the source is from a time before the rule.
        let (user, mut browser) = signed_in(&world);
        let code = code(&world, &mut browser);
        let response = exchange(&world, &code, VERIFIER);
        let expected = (403, String::from("permission_denied"));
        assert_eq!(problem(&response), expected, "{rule:?}");
        assert_eq!(world.ports.store.session_count(user), 1, "{rule:?}");
        assert_declared(&world, EXCHANGE, &[expected]);
    }
}

/// The first read is before the write of the new session, and the second read is after it. A ban
/// between the two reads did not see the new session.
#[test]
fn adm_2_pwl_7_a_handoff_of_a_disabled_account_gives_account_disabled_and_no_session() {
    let disabled = (403, String::from("account_disabled"));
    let unavailable = (503, String::from("unavailable"));
    for (reads, expected) in [
        (&[Read::Disabled][..], &disabled),
        (&[Read::Active, Read::Disabled], &disabled),
        (&[Read::Failed], &unavailable),
        (&[Read::Active, Read::Failed], &unavailable),
    ] {
        let accounts = Accounts::default();
        let world = World::with(|config| config, |builder| builder.feature(accounts.clone()));
        let (user, mut browser) = signed_in(&world);
        let code = code(&world, &mut browser);
        accounts.next(reads);
        let response = exchange(&world, &code, VERIFIER);
        assert_eq!(problem(&response), *expected, "{}", reads.len());
        assert_eq!(world.ports.store.session_count(user), 1, "{}", reads.len());
        assert_eq!(problem(&exchange(&world, &code, VERIFIER)), refused());
    }
    assert_declared(&World::new(), EXCHANGE, &[disabled]);
}
