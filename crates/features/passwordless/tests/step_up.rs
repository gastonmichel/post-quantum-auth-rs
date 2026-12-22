//! The step-up with an email link over HTTP: `POST /v1/reauthenticate/email` and
//! `POST /v1/reauthenticate/email/complete` (SES-5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;

use http::Response;
use http::header::{AUTHORIZATION, CONTENT_TYPE, SET_COOKIE};
use pqauth_core::challenge::{ChallengePurpose, ChallengeStore as _};
use pqauth_core::contracts::StepUpMethod;
use pqauth_core::events::{EventKind, Outcome};
use pqauth_core::mail::{OutboundEmail, ReauthenticationLink};
use pqauth_core::route::{RateClass, Requirement};
use pqauth_core::session::{
    AuthMethod, MethodRecord, Session, SessionRows, SessionStore as _, Strength,
};
use pqauth_core::sessions::{require, rotate_token};
use pqauth_core::step_up::step_up_methods;
use pqauth_core::user::UserStore as _;
use pqauth_core::{Caller, Cx};
use pqauth_credentials::store::{CredentialStore as _, StoredPassword};
use pqauth_credentials::{Credentials, CredentialsConfig};
use pqauth_crypto::password::PasswordHash;
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_http::Buffered;
use pqauth_passwordless::step_up::CompleteEmailStepUpInput;
use pqauth_testkit::{FakeEntropy, MemoryEventSink, now_or_never};
use pqauth_types::{Email, SessionId, Timestamp, UserId};
use serde_json::json;
use world::hooked::{Hooked, Steps};
use world::{Browser, World, assert_declared, json, problem};

/// The route that asks for a step-up link.
const START: &str = "/v1/reauthenticate/email";

/// The route that completes a step-up with the link.
const FINISH: &str = "/v1/reauthenticate/email/complete";

/// The name of the session cookie (API-4).
const SESSION: &str = "__Host-pqauth.session";

const MINUTE: u64 = 60;

fn later(at: Timestamp, seconds: i64) -> Timestamp {
    Timestamp::from_unix_micros(at.unix_micros() + seconds * 1_000_000).unwrap()
}

/// Writes the session `n` of `user` with one email link, 20 minutes before the time of the
/// clock. Thus the session is not fresh. Gives a browser that has its cookie.
fn old_session(world: &World, user: UserId, n: u8) -> Browser {
    let created = later(world.now(), -1200);
    let token = token::generate(TokenKind::Session, &FakeEntropy::with_seed(n.into())).unwrap();
    let rows = SessionRows {
        session: Session {
            id: SessionId::new(created, [n; 10]).unwrap(),
            user_id: user,
            created_at: created,
            last_seen_at: world.now(),
            idle_expires_at: later(world.now(), 86_400),
            absolute_expires_at: later(world.now(), 30 * 86_400),
            authenticated_at: created,
            assurance: 1,
            fresh_assurance: 1,
            classical: false,
            persistent: true,
            ip: None,
            user_agent: None,
        },
        token_digest: token::digest(&token),
        methods: vec![MethodRecord {
            method: AuthMethod::EmailLink,
            strength: Strength::Symmetric,
            at: created,
        }],
    };
    now_or_never(world.ports.store.create_session(&rows))
        .unwrap()
        .unwrap();
    let mut browser = Browser::default();
    let value = token.expose_secret().to_owned();
    browser.cookies.insert(SESSION.to_owned(), value);
    browser
}

/// The user 1 and a browser with a session that is not fresh.
fn signed_in(world: &World) -> (UserId, Browser) {
    let user = world.user(1);
    (user, old_session(world, user, 7))
}

fn start(world: &World, browser: &mut Browser) -> Response<Buffered> {
    browser.post(world, START, "{}")
}

fn finish(world: &World, browser: &mut Browser, token: &str) -> Response<Buffered> {
    browser.post(world, FINISH, &json!({ "token": token }).to_string())
}

/// Gives the last message, which must be a `ReauthenticationLink`.
fn message(world: &World) -> ReauthenticationLink {
    let messages = world.messages();
    let Some(OutboundEmail::ReauthenticationLink(message)) = messages.last() else {
        panic!("the outbox has no ReauthenticationLink message: {messages:?}");
    };
    message.clone()
}

/// Asks for a link from `browser`, and gives the token of the message.
fn link(world: &World, browser: &mut Browser) -> String {
    let response = start(world, browser);
    assert_eq!(response.status(), 202, "{}", json(&response));
    let link = message(world).link;
    link.split_once("?token=").unwrap().1.to_owned()
}

fn caller(token: &str) -> Caller {
    Caller {
        credential: Some(pqauth_types::Secret::new(token.to_owned())),
        ..Caller::default()
    }
}

/// Gives the result of `requirement` for the session of `browser`.
fn satisfies(world: &World, browser: &Browser, requirement: Requirement) -> bool {
    let caller = caller(browser.cookie(SESSION).unwrap());
    let cx = now_or_never(Cx::resolve(&world.auth, caller))
        .unwrap()
        .unwrap();
    require(&cx, requirement).is_ok()
}

fn session_of(world: &World, browser: &Browser) -> Option<Session> {
    let token = SecretToken::parse(TokenKind::Session, browser.cookie(SESSION).unwrap()).unwrap();
    let digest = token::digest(&token);
    let found = world.ports.store.find_session(&digest, world.now());
    let found = now_or_never(found).unwrap().unwrap();
    found.map(|(session, _)| session)
}

fn code(status: u16, code: &str) -> (u16, String) {
    (status, code.to_owned())
}

fn with_credentials(ports: &pqauth_testkit::TestPorts) -> World {
    let store = ports.store.clone();
    World::on_ports(
        ports.clone(),
        |config| config,
        |builder| builder.feature(Credentials::new(CredentialsConfig::default(), store)),
        |ports| ports.store.clone(),
    )
}

fn password() -> StoredPassword {
    StoredPassword {
        hash: PasswordHash::from_phc("$argon2id$v=19$m=8,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo"),
        pepper_version: None,
        updated_at: Timestamp::from_unix_micros(1).unwrap(),
        reset_required_at: None,
    }
}

/// A world whose feature store runs the steps of `steps`.
fn hooked(steps: &Steps) -> World {
    let steps = steps.clone();
    World::with_store(
        |config| config,
        |builder| builder,
        |ports| Hooked {
            inner: ports.store.clone(),
            steps,
        },
    )
}

/// Puts `step` between the read of the link and its claim.
fn after_find(steps: &Steps, step: impl FnOnce() + Send + 'static) {
    *steps.after_find.lock().unwrap() = Some(Box::new(step));
}

#[test]
fn ses_5_an_email_link_is_a_step_up_method_only_with_a_verified_address() {
    let world = World::new();
    let cx = Cx::new(&world.auth, Caller::default());
    let list = |user| {
        now_or_never(step_up_methods(&cx, user, Requirement::FreshSession))
            .unwrap()
            .unwrap()
    };
    assert_eq!(list(world.user(1)), [StepUpMethod::EmailLink]);
    assert_eq!(list(world.unverified_user(2)), []);
}

#[test]
fn ses_5_a_step_up_request_sends_a_link_to_the_verified_address_of_the_user() {
    let world = World::new();
    let (user, mut browser) = signed_in(&world);
    let response = start(&world, &mut browser);
    assert_eq!(response.status(), 202, "{}", json(&response));
    assert!(response.headers().get(SET_COOKIE).is_none());
    let expires_at = later(world.now(), 600);
    assert_eq!(
        json(&response),
        json!({ "status": "sent", "expires_at": expires_at.to_string() })
    );

    let message = message(&world);
    assert_eq!(message.to, Email::new("user1@example.com"));
    assert_eq!(message.display_name.as_deref(), Some("User 1"));
    assert_eq!(message.expires_at, expires_at);
    assert_eq!(
        message.request.client_address,
        Some(world::CLIENT.parse().unwrap())
    );
    let (page, token) = message.link.split_once("?token=").unwrap();
    let base = pqauth_testkit::fixtures::BASE_URL;
    assert_eq!(page, format!("{base}/reauthenticate/email"));
    // CRY-5: the store has only the digest of the token.
    let token = SecretToken::parse(TokenKind::OneTime, token).unwrap();
    let challenges = world.ports.store.challenges();
    let [challenge] = challenges.as_slice() else {
        panic!("{challenges:?}");
    };
    assert_eq!(challenge.purpose, ChallengePurpose::StepUp);
    assert_eq!(challenge.user_id, Some(user));
    let stored = challenge.secret_digest.unwrap();
    assert_eq!(stored.as_bytes(), token::digest(&token).as_bytes());
}

#[test]
fn ses_5_the_application_sets_the_page_of_the_step_up_link() {
    let world = World::with(
        |mut config| {
            config.reauthentication_page = String::from("/confirm");
            config
        },
        |builder| builder,
    );
    let (_, mut browser) = signed_in(&world);
    start(&world, &mut browser);
    let base = pqauth_testkit::fixtures::BASE_URL;
    let expected = format!("{base}/confirm?token=pqc_");
    assert!(message(&world).link.starts_with(&expected));
}

#[test]
fn ses_5_the_link_makes_the_session_fresh_at_assurance_1_and_rotates_its_token() {
    let world = World::new();
    let (user, mut browser) = signed_in(&world);
    let token = link(&world, &mut browser);
    assert!(!satisfies(&world, &browser, Requirement::FreshSession));
    let before = browser.clone();

    let response = finish(&world, &mut browser, &token);
    assert_eq!(response.status(), 200, "{}", json(&response));
    let body = json(&response);
    assert_eq!(body["user"]["id"], user.to_string());
    assert_eq!(body["session"]["assurance"], 1);
    assert!(satisfies(&world, &browser, Requirement::FreshSession));
    // SES-5: the admin routes must have a second factor.
    assert!(!satisfies(&world, &browser, Requirement::FreshSecondFactor));
    // SES-3: the earlier token stops at once.
    assert!(session_of(&world, &before).is_none());
    let session = session_of(&world, &browser).unwrap();
    assert_eq!(body["session"]["id"], session.id.to_string());
    assert_eq!((session.assurance, session.fresh_assurance), (1, 1));
    assert_eq!(session.authenticated_at, world.now());
    assert!(!session.classical);
    let methods = world.ports.store.session_methods(session.id);
    let link = MethodRecord {
        method: AuthMethod::EmailLink,
        strength: Strength::Symmetric,
        at: world.now(),
    };
    assert_eq!(methods, [link]);
    // SES-5, SES-10: the browser does not become a known device.
    assert_eq!(browser.cookies.len(), 1, "{:?}", browser.cookies);
    assert!(world.ports.store.devices(user).is_empty());
}

#[test]
fn ses_5_a_step_up_link_works_one_time() {
    let world = World::new();
    let (_, mut browser) = signed_in(&world);
    let token = link(&world, &mut browser);
    assert_eq!(finish(&world, &mut browser, &token).status(), 200);
    let session = session_of(&world, &browser);
    let second = finish(&world, &mut browser, &token);
    assert_eq!(problem(&second), code(410, "challenge_consumed"));
    assert_eq!(session_of(&world, &browser), session);
}

#[test]
fn ses_5_a_different_session_gets_wrong_browser_and_the_link_stays_open() {
    let world = World::new();
    let (user, mut browser) = signed_in(&world);
    let token = link(&world, &mut browser);
    let mut same_user = old_session(&world, user, 8);
    let other = world.user(2);
    let mut other_user = old_session(&world, other, 9);
    for wrong in [&mut same_user, &mut other_user] {
        let before = session_of(&world, wrong);
        let response = finish(&world, wrong, &token);
        assert_eq!(problem(&response), code(403, "wrong_browser"));
        assert_eq!(session_of(&world, wrong), before);
    }
    assert_eq!(finish(&world, &mut browser, &token).status(), 200);
}

#[test]
fn ses_5_the_two_email_routes_need_a_session() {
    let world = World::new();
    let (_, mut browser) = signed_in(&world);
    let token = link(&world, &mut browser);
    let mut anonymous = Browser::default();
    let refused = code(401, "unauthenticated");
    assert_eq!(problem(&start(&world, &mut anonymous)), refused);
    assert_eq!(problem(&finish(&world, &mut anonymous, &token)), refused);
    assert_eq!(finish(&world, &mut browser, &token).status(), 200);
}

#[test]
fn ses_5_an_unknown_or_expired_step_up_token_does_not_change_the_session() {
    let world = World::new();
    let (_, mut browser) = signed_in(&world);
    let token = link(&world, &mut browser);
    let unknown = token::generate(TokenKind::OneTime, &FakeEntropy::with_seed(3)).unwrap();
    for wrong in ["", "pqc_short", unknown.expose_secret()] {
        let response = finish(&world, &mut browser, wrong);
        assert_eq!(problem(&response), code(401, "invalid_token"), "{wrong}");
    }
    // PWL-1: the life of the link is the life of a sign-in link.
    world.ports.clock.advance(Duration::from_secs(10 * MINUTE));
    let response = finish(&world, &mut browser, &token);
    assert_eq!(problem(&response), code(410, "challenge_expired"));
    assert!(!satisfies(&world, &browser, Requirement::FreshSession));
}

#[test]
fn ses_5_a_new_request_ends_the_earlier_link_of_the_session() {
    let world = World::new();
    let (_, mut browser) = signed_in(&world);
    let first = link(&world, &mut browser);
    let second = link(&world, &mut browser);
    let response = finish(&world, &mut browser, &first);
    assert_eq!(problem(&response), code(401, "invalid_token"));
    assert_eq!(finish(&world, &mut browser, &second).status(), 200);
}

#[test]
fn ses_5_a_sign_in_link_is_not_a_step_up_link_and_the_reverse() {
    let world = World::new();
    let (_, mut browser) = signed_in(&world);
    browser.ask(&world, "user1@example.com");
    let sign_in = world.link_token();
    let response = finish(&world, &mut browser, &sign_in);
    assert_eq!(problem(&response), code(401, "invalid_token"));

    let step_up = link(&world, &mut browser);
    let response = browser.open_link(&world, &step_up);
    assert_eq!(problem(&response), code(401, "invalid_token"));
    // The two wrong answers closed none of the two links.
    assert_eq!(finish(&world, &mut browser, &step_up).status(), 200);
    assert_eq!(browser.open_link(&world, &sign_in).status(), 200);
}

#[test]
fn pwl_7_ses_5_a_handoff_code_is_not_a_step_up_link_and_the_reverse() {
    // The verifier and the challenge of RFC 7636, appendix B.
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let body = json!({ "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" });
    let world = World::new();
    let (_, mut browser) = signed_in(&world);
    let handoff = json(&browser.post(&world, "/v1/handoff", &body.to_string()));
    let handoff = handoff["code"].as_str().unwrap();
    let response = finish(&world, &mut browser, handoff);
    assert_eq!(problem(&response), code(401, "invalid_token"));

    let step_up = link(&world, &mut browser);
    let exchange = |token: &str| {
        let body = json!({ "code": token, "code_verifier": VERIFIER }).to_string();
        Browser::default().post(&world, "/v1/handoff/exchange", &body)
    };
    assert_eq!(problem(&exchange(&step_up)), code(401, "invalid_token"));
    assert_eq!(finish(&world, &mut browser, &step_up).status(), 200);
    assert_eq!(exchange(handoff).status(), 200);
}

#[test]
fn ses_5_a_link_that_the_server_sent_before_a_change_of_the_address_does_not_work() {
    let steps = Steps::default();
    let world = hooked(&steps);
    let (user, mut browser) = signed_in(&world);
    let token = link(&world, &mut browser);
    // An application can change the address. Each session of the user then ends.
    let (store, now) = (world.ports.store.clone(), world.now());
    after_find(&steps, move || {
        let email = Email::new("new@example.com");
        let changed = now_or_never(store.set_user_email(user, &email, now)).unwrap();
        assert!(changed.unwrap().is_some());
    });
    let response = finish(&world, &mut browser, &token);
    assert_eq!(problem(&response), code(401, "invalid_token"));
    assert!(session_of(&world, &browser).is_none());
    // A new session of the user cannot use the link.
    let mut next = old_session(&world, user, 8);
    let response = finish(&world, &mut next, &token);
    assert_ne!(response.status(), 200);
}

#[test]
fn ses_5_ses_11_a_deny_ends_the_open_step_up_link() {
    let world = World::new();
    let (user, mut browser) = signed_in(&world);
    let token = link(&world, &mut browser);
    let denied = world.ports.store.deny_sign_ins(user, world.now());
    now_or_never(denied).unwrap().unwrap();
    let response = finish(&world, &mut browser, &token);
    assert_eq!(problem(&response), code(410, "challenge_consumed"));
}

#[test]
fn ses_5_a_user_with_no_verified_address_gets_email_not_verified() {
    let world = World::new();
    let user = world.unverified_user(1);
    let mut browser = old_session(&world, user, 7);
    let response = start(&world, &mut browser);
    assert_eq!(problem(&response), code(403, "email_not_verified"));
    assert_eq!(world.messages(), []);
    assert!(world.ports.store.challenges().is_empty());
}

#[test]
fn ses_5_an_account_with_a_password_cannot_use_the_email_link() {
    let ports = pqauth_testkit::TestPorts::new();
    let world = with_credentials(&ports);
    let (user, mut browser) = signed_in(&world);
    let token = link(&world, &mut browser);
    let before = session_of(&world, &browser);
    // The user adds a password between the start and the end.
    let stored = password();
    let added = ports.store.create_password(user, &stored);
    now_or_never(added).unwrap().unwrap();

    for response in [
        finish(&world, &mut browser, &token),
        start(&world, &mut browser),
    ] {
        assert_eq!(problem(&response), code(403, "reauthentication_required"));
        assert_eq!(json(&response)["methods"], json!(["password"]));
    }
    assert_eq!(session_of(&world, &browser), before);
    assert_eq!(world.messages().len(), 1);
}

/// The batch of the first password ends the link too. Thus a password that comes after the
/// account check also stops the step-up.
#[test]
fn ses_5_a_password_that_comes_after_the_account_check_stops_the_step_up() {
    let steps = Steps::default();
    let world = hooked(&steps);
    let (user, mut browser) = signed_in(&world);
    let token = link(&world, &mut browser);
    let session = session_of(&world, &browser).unwrap().id;
    let store = world.ports.store.clone();
    after_find(&steps, move || {
        let stored = password();
        let first = store.complete_first_password(user, &stored, Some(session));
        now_or_never(first).unwrap().unwrap();
    });
    let response = finish(&world, &mut browser, &token);
    assert_eq!(problem(&response), code(410, "challenge_consumed"));
    assert!(!satisfies(&world, &browser, Requirement::FreshSession));
}

#[test]
fn ses_5_two_completions_at_the_same_time_give_one_step_up() {
    let steps = Steps::default();
    let world = hooked(&steps);
    let (_, mut browser) = signed_in(&world);
    let token = link(&world, &mut browser);
    let (service, mut rival) = (world.service.clone(), browser.clone());
    let mut request = rival.request(FINISH, &json!({ "token": token }).to_string());
    let peer = pqauth_http::PeerAddress(world::CLIENT.parse().unwrap());
    request.extensions_mut().insert(peer);
    let won = std::sync::Arc::new(std::sync::Mutex::new(None));
    let result = won.clone();
    after_find(&steps, move || {
        let response = now_or_never(service.handle(request)).unwrap();
        *result.lock().unwrap() = Some(response);
    });

    let lost = finish(&world, &mut browser, &token);
    assert_eq!(problem(&lost), code(410, "challenge_consumed"));
    assert!(lost.headers().get(SET_COOKIE).is_none());
    let won = won.lock().unwrap().take().unwrap();
    assert_eq!(won.status(), 200);
    rival.apply(&won);
    assert!(satisfies(&world, &rival, Requirement::FreshSession));
}

#[test]
fn ses_3_ses_5_a_token_that_rotates_during_the_completion_refuses_the_step_up() {
    let steps = Steps::default();
    let world = hooked(&steps);
    let (_, mut browser) = signed_in(&world);
    let token = link(&world, &mut browser);
    let (auth, old) = (
        world.auth.clone(),
        browser.cookie(SESSION).unwrap().to_owned(),
    );
    let rotated = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let new = rotated.clone();
    after_find(&steps, move || {
        let cx = now_or_never(Cx::resolve(&auth, caller(&old))).unwrap();
        let issued = now_or_never(rotate_token(&cx.unwrap())).unwrap().unwrap();
        issued
            .token
            .expose_secret()
            .clone_into(&mut new.lock().unwrap());
    });
    let response = finish(&world, &mut browser, &token);
    assert_eq!(problem(&response), code(401, "unauthenticated"));

    // The claim and the rotation are one batch. Thus the link is still open for the session.
    let value = rotated.lock().unwrap().clone();
    browser.cookies.insert(SESSION.to_owned(), value);
    assert!(!satisfies(&world, &browser, Requirement::FreshSession));
    assert_eq!(finish(&world, &mut browser, &token).status(), 200);
}

#[test]
fn ses_5_a_link_that_expires_during_the_completion_refuses_the_step_up() {
    let steps = Steps::default();
    let world = hooked(&steps);
    let (_, mut browser) = signed_in(&world);
    let token = link(&world, &mut browser);
    let clock = world.ports.clock.clone();
    after_find(&steps, move || {
        clock.advance(Duration::from_secs(10 * MINUTE));
    });
    let response = finish(&world, &mut browser, &token);
    assert_eq!(problem(&response), code(410, "challenge_expired"));
}

#[test]
fn pwl_7_ses_5_a_handoff_session_becomes_fresh_after_the_step_up() {
    let world = World::new();
    let (_, mut browser) = signed_in(&world);
    let body = json!({ "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" });
    let handoff = json(&browser.post(&world, "/v1/handoff", &body.to_string()));
    let body = json!({
        "code": handoff["code"],
        "code_verifier": "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
    });
    let mut receiver = Browser::default();
    let response = receiver.post(&world, "/v1/handoff/exchange", &body.to_string());
    assert_eq!(response.status(), 200, "{}", json(&response));
    assert!(!satisfies(&world, &receiver, Requirement::FreshSession));
    let token = link(&world, &mut receiver);
    assert_eq!(finish(&world, &mut receiver, &token).status(), 200);
    assert!(satisfies(&world, &receiver, Requirement::FreshSession));
}

#[test]
fn arc_7_ses_5_the_two_email_routes_have_the_classes_send_and_token() {
    let world = World::new();
    let class = |path: &str| {
        let mut routes = world.auth.routes();
        routes.find(|route| route.path == path).unwrap().rate_class
    };
    assert_eq!(class(START), RateClass::Send);
    assert_eq!(class(FINISH), RateClass::Token);
    let (_, mut browser) = signed_in(&world);
    let statuses: Vec<u16> = (0..4)
        .map(|_| start(&world, &mut browser).status().as_u16())
        .collect();
    assert_eq!(statuses, [202, 202, 202, 429]);
    let last = (0..31).map(|_| problem(&finish(&world, &mut browser, "wrong")));
    assert_eq!(last.last(), Some(code(429, "rate_limited")));
}

#[test]
fn arc_7_ses_5_over_the_recipient_limit_the_open_link_stays_and_no_message_goes_out() {
    let world = World::new();
    let (_, mut browser) = signed_in(&world);
    let mut token = String::new();
    for _ in 0..3 {
        token = link(&world, &mut browser);
        // The limit by client address of the send class is 3 in one minute.
        world.ports.clock.advance(Duration::from_secs(61));
    }
    let response = start(&world, &mut browser);
    assert_eq!(response.status(), 202);
    assert_eq!(json(&response)["status"], "sent");
    assert_eq!(world.messages().len(), 3);
    assert_eq!(finish(&world, &mut browser, &token).status(), 200);
}

#[test]
fn plt_2_ses_5_no_event_debug_text_or_problem_shows_the_token_of_the_link() {
    let sink = MemoryEventSink::default();
    let events = sink.clone();
    let world = World::with(|config| config, |builder| builder.event_sink(events));
    let (user, mut browser) = signed_in(&world);
    let response = start(&world, &mut browser);
    let sent = message(&world);
    let token = sent.link.split_once("?token=").unwrap().1.to_owned();
    let answer = String::from_utf8(response.body().bytes().to_vec()).unwrap();
    assert!(!answer.contains("pqc_"), "{answer}");
    assert!(!format!("{sent:?}").contains("pqc_"));
    let body = json!({ "token": token }).to_string();
    let input: CompleteEmailStepUpInput = serde_json::from_str(&body).unwrap();
    assert!(!format!("{input:?}").contains("pqc_"));

    let mut other = old_session(&world, user, 8);
    let wrong = finish(&world, &mut other, &token);
    let wrong = String::from_utf8(wrong.body().bytes().to_vec()).unwrap();
    assert!(
        !wrong.contains("pqc_") && !wrong.contains("pqs_"),
        "{wrong}"
    );
    finish(&world, &mut browser, &token);
    let events = sink.events();
    let id = world.ports.store.challenges()[0].id;
    assert!(events.iter().any(|event| {
        event.kind == EventKind::ChallengeIssued(id)
            && event.outcome == Outcome::Success
            && event.subject == Some(user.into())
            && event.method == Some(AuthMethod::EmailLink)
    }));
    let text = format!("{events:?}");
    assert!(!text.contains("pqc_") && !text.contains("pqs_"), "{text}");
}

/// A client with a bearer credential proves presence with the link too (API-4, API-5).
#[test]
fn api_4_ses_5_a_bearer_client_gets_its_new_token_in_the_body() {
    let world = World::new();
    let (_, browser) = signed_in(&world);
    let credential = browser.cookie(SESSION).unwrap();
    let send = |path: &str, body: serde_json::Value| {
        let request = http::Request::builder()
            .method(http::Method::POST)
            .uri(path)
            .header(CONTENT_TYPE, "application/json")
            .header(AUTHORIZATION, format!("Bearer {credential}"))
            .body(Buffered::from(body.to_string().into_bytes()));
        world.send(request.unwrap())
    };
    assert_eq!(send(START, json!({})).status(), 202);
    let link = message(&world).link;
    let token = link.split_once("?token=").unwrap().1;
    let body = json!({ "token": token, "token_transport": "body" });
    let response = send(FINISH, body);
    assert_eq!(response.status(), 200, "{}", json(&response));
    assert!(response.headers().get(SET_COOKIE).is_none());
    let new = json(&response)["session_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut fresh = Browser::default();
    fresh.cookies.insert(SESSION.to_owned(), new);
    assert!(satisfies(&world, &fresh, Requirement::FreshSession));
}

#[test]
fn api_10_ses_5_the_two_email_routes_declare_each_error_that_they_give() {
    let ports = pqauth_testkit::TestPorts::new();
    let world = with_credentials(&ports);
    let (owner, mut browser) = signed_in(&world);
    let unverified = world.unverified_user(2);
    let mut unverified = old_session(&world, unverified, 9);
    let mut other = old_session(&world, owner, 8);
    let mut starts = vec![
        problem(&start(&world, &mut Browser::default())),
        problem(&start(&world, &mut unverified)),
    ];
    let mut finishes = vec![
        problem(&finish(&world, &mut Browser::default(), "wrong")),
        problem(&finish(&world, &mut browser, "wrong")),
        problem(&browser.post(&world, FINISH, "{}")),
    ];
    world.ports.clock.advance(Duration::from_secs(61));
    let used = link(&world, &mut browser);
    finishes.push(problem(&finish(&world, &mut other, &used)));
    finish(&world, &mut browser, &used);
    finishes.push(problem(&finish(&world, &mut browser, &used)));
    let expired = link(&world, &mut browser);
    world.ports.clock.advance(Duration::from_secs(10 * MINUTE));
    finishes.push(problem(&finish(&world, &mut browser, &expired)));
    let stored = password();
    let added = ports.store.create_password(owner, &stored);
    now_or_never(added).unwrap().unwrap();
    finishes.push(problem(&finish(&world, &mut browser, &expired)));
    starts.push(problem(&start(&world, &mut browser)));
    for _ in 0..4 {
        starts.push(problem(&start(&world, &mut browser)));
    }
    starts.dedup();
    for _ in 0..31 {
        finishes.push(problem(&finish(&world, &mut browser, "wrong")));
    }
    finishes.dedup();
    let codes = |problems: &[(u16, String)]| -> Vec<String> {
        problems.iter().map(|(_, code)| code.clone()).collect()
    };
    assert_eq!(
        codes(&starts),
        [
            "unauthenticated",
            "email_not_verified",
            "reauthentication_required",
            "rate_limited"
        ]
    );
    assert_eq!(
        codes(&finishes),
        [
            "unauthenticated",
            "invalid_token",
            "validation_failed",
            "wrong_browser",
            "challenge_consumed",
            "challenge_expired",
            "reauthentication_required",
            "invalid_token",
            "rate_limited"
        ]
    );
    assert_declared(&world, START, &starts);
    assert_declared(&world, FINISH, &finishes);
}

/// Gives the `challenge_failed` events of `sink`.
fn failures(sink: &MemoryEventSink) -> Vec<pqauth_core::events::AuditEvent> {
    sink.events()
        .into_iter()
        .filter(|event| matches!(event.kind, EventKind::ChallengeFailed(_)))
        .collect()
}

#[test]
fn plt_2_ses_5_a_step_up_link_in_a_different_session_records_challenge_failed() {
    let sink = MemoryEventSink::default();
    let events = sink.clone();
    let world = World::with(|config| config, |builder| builder.event_sink(events));
    let (user, mut browser) = signed_in(&world);
    let token = link(&world, &mut browser);
    let mut other = old_session(&world, user, 8);
    let response = finish(&world, &mut other, &token);
    assert_eq!(problem(&response), code(403, "wrong_browser"));
    let id = world.ports.store.challenges()[0].id;
    let found: Vec<_> = failures(&sink)
        .into_iter()
        .map(|event| (event.kind, event.outcome, event.subject, event.method))
        .collect();
    assert_eq!(
        found,
        [(
            EventKind::ChallengeFailed(id),
            Outcome::Failure,
            Some(user.into()),
            Some(AuthMethod::EmailLink)
        )]
    );
}

#[test]
fn plt_2_ses_5_a_used_or_expired_step_up_link_in_a_different_session_records_no_event() {
    let sink = MemoryEventSink::default();
    let events = sink.clone();
    let world = World::with(|config| config, |builder| builder.event_sink(events));
    let (user, mut browser) = signed_in(&world);
    let spent = link(&world, &mut browser);
    assert_eq!(finish(&world, &mut browser, &spent).status(), 200);
    let mut other = old_session(&world, user, 8);
    assert_eq!(problem(&finish(&world, &mut other, &spent)).0, 403);
    let expired = link(&world, &mut browser);
    world.ports.clock.advance(Duration::from_secs(10 * MINUTE));
    let mut late = old_session(&world, user, 9);
    let response = finish(&world, &mut late, &expired);
    assert_eq!(problem(&response), code(403, "wrong_browser"));
    assert_eq!(failures(&sink), []);
}

#[test]
fn plt_2_ses_5_an_error_of_the_clock_keeps_the_reply_wrong_browser_and_records_no_event() {
    let (sink, steps) = (MemoryEventSink::default(), Steps::default());
    let (events, hooks) = (sink.clone(), steps.clone());
    let world = World::with_store(
        |config| config,
        |builder| builder.event_sink(events),
        |ports| Hooked {
            inner: ports.store.clone(),
            steps: hooks,
        },
    );
    let (user, mut browser) = signed_in(&world);
    let token = link(&world, &mut browser);
    let mut other = old_session(&world, user, 8);
    // After the read of the link, the time of the clock is after the last valid timestamp.
    let clock = world.ports.clock.clone();
    after_find(&steps, move || {
        clock.advance(Duration::from_hours(10_000 * 366 * 24));
    });
    let response = finish(&world, &mut other, &token);
    assert_eq!(problem(&response), code(403, "wrong_browser"));
    assert_eq!(failures(&sink), []);
}
