//! The bans (ADM-2, SES-11, PWL-7, AKY-1).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::sync::{Arc, Mutex};

use http::Method;
use pqauth_core::contracts::{Contracts, KernelEvent, Listener};
use pqauth_core::events::{Actor, EventKind, Principal};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::operation::OperationId;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::user::UserStore as _;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_testkit::now_or_never;
use serde_json::{Value, json};
use world::{Answer, Browser, CONFLICT, DISABLED, DONE, NOT_FOUND, PASSWORD, Proof, REASON, World};

/// The example of RFC 7636.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

fn reason() -> Value {
    json!({"reason": REASON})
}

/// Starts a sign-in with the password of the user `n`.
fn password(world: &World, browser: &mut Browser, n: u8, password: &str) -> Answer {
    let body = json!({"email": format!("user{n}@example.com"), "password": password});
    browser.post(world, "/v1/sign-in/password", &body)
}

/// Gives the token of the last sign-in link.
fn link_token(world: &World) -> String {
    let messages = world.messages();
    let Some(OutboundEmail::SignInLink(message)) = messages.last() else {
        panic!("{messages:?}");
    };
    message.link.split_once("token=").unwrap().1.to_owned()
}

/// Does a sign-in with an email link in `browser`.
fn email_link(world: &World, browser: &mut Browser, n: u8) -> Answer {
    let body = json!({"email": format!("user{n}@example.com")});
    let start = browser.post(world, "/v1/sign-in/email", &body);
    assert!(start.status < 300, "{start:?}");
    complete_link(world, browser, &link_token(world))
}

fn complete_link(world: &World, browser: &mut Browser, token: &str) -> Answer {
    browser.post(
        world,
        "/v1/sign-in/email/complete",
        &json!({"token": token}),
    )
}

/// Does a sign-in with GitHub in `browser`, and gives the answer of the callback.
fn provider(world: &World, browser: &mut Browser) -> Answer {
    let body = json!({"redirect_to": "/welcome", "error_redirect_to": "/oops"});
    let start = browser.post(world, "/v1/sign-in/oauth/github", &body);
    assert_eq!(start.status, 200, "{start:?}");
    let url = start.body.to_string();
    let state = url.split_once("state=").unwrap().1;
    let state = state.split(['&', '"']).next().unwrap();
    let path = format!("/v1/oauth/callback/github?code=c&state={state}");
    browser.get(world, &path)
}

#[test]
fn adm_2_a_ban_deletes_the_sessions_and_emits_its_end_time_but_not_the_reason() {
    let world = World::new();
    let mut admin = world.administrator(1, &["admin"]);
    let user = world.user(2);
    let mut sessions = [(); 2].map(|()| world.session(user, Proof::One));
    for session in &mut sessions {
        assert!(session.is_signed_in(&world));
    }
    let end = world.at(60);
    let body = json!({"reason": REASON, "expires_at": end});
    assert_eq!(admin.ban(&world, user, &body).code(), DONE);
    for session in &mut sessions {
        assert!(!session.is_signed_in(&world));
    }
    assert!(admin.is_signed_in(&world));
    let events = world.admin_events();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].actor, Actor::Administrator(admin.user));
    assert_eq!(events[0].subject, Some(Principal::from(user)));
    let EventKind::UserBanned(ban) = &events[0].kind else {
        panic!("{events:?}");
    };
    assert_eq!(ban.expires_at, Some(end));
    let all = format!("{:?}", world.events.events());
    assert!(!all.contains("private note"), "{all}");

    assert_eq!(admin.unban(&world, user).code(), DONE);
    let last = world.admin_events().pop().unwrap();
    assert_eq!(last.kind, EventKind::UserUnbanned);
    assert_eq!(last.subject, Some(Principal::from(user)));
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
        FeatureId::Tokens
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.listener(Arc::new(Listening(self.0.clone())));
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

/// OAP-12: the OAuth provider revokes the grants of the user after this event.
#[test]
fn adm_2_oap_12_a_ban_gives_the_listeners_an_event_and_one_audit_event() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let log = events.clone();
    let world = World::with_builder(move |builder| builder.feature(Listening(log)));
    let mut admin = world.administrator(1, &["admin"]);
    let user = world.user(2);
    world.session(user, Proof::One);
    events.lock().unwrap().clear();
    assert_eq!(admin.ban(&world, user, &reason()).code(), DONE);
    let seen = events.lock().unwrap().clone();
    assert!(
        matches!(seen[..], [KernelEvent::SessionRevoked(_), KernelEvent::UserBanned(banned)] if banned == user),
        "{seen:?}"
    );
    assert_eq!(world.admin_events().len(), 1);
    assert_eq!(admin.unban(&world, user).code(), DONE);
    assert_eq!(events.lock().unwrap().len(), 2);
}

#[test]
fn adm_2_a_ban_stops_each_sign_in_that_waits_for_a_next_step() {
    let world = World::new();
    let mut admin = world.administrator(1, &["admin"]);
    let user = world.user(2);

    // A browser that must confirm the device.
    let mut unknown = Browser::new(user);
    let started = password(&world, &mut unknown, 2, PASSWORD);
    assert_eq!(started.status, 200, "{started:?}");
    let messages = world.messages();
    let Some(OutboundEmail::DeviceConfirmation(message)) = messages.last() else {
        panic!("{messages:?}");
    };
    let query = message.link.split_once('?').unwrap().1;
    let value = |name: &str| {
        let mut pairs = query.split('&');
        let found = pairs.find_map(|pair| pair.strip_prefix(&format!("{name}=")));
        found.unwrap().to_owned()
    };
    let (challenge, token) = (value("challenge"), value("token"));

    // A browser that waits for the email link.
    let mut mail = world.known_browser(user);
    let body = json!({"email": "user2@example.com"});
    let start = mail.post(&world, "/v1/sign-in/email", &body);
    assert!(start.status < 300);
    let link = link_token(&world);

    assert_eq!(admin.ban(&world, user, &reason()).code(), DONE);
    // The end of the ban does not open the sign-ins again (SES-11).
    assert_eq!(admin.unban(&world, user).code(), DONE);
    let path = format!("/v1/challenges/{challenge}/verify");
    let body = json!({"method": "device_confirmation", "code": token});
    let confirmed = unknown.post(&world, &path, &body);
    assert!(confirmed.status >= 400, "{confirmed:?}");
    let completed = complete_link(&world, &mut mail, &link);
    assert!(completed.status >= 400, "{completed:?}");
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn adm_2_the_password_sign_in_gives_account_disabled_only_for_the_correct_password() {
    let world = World::new();
    let user = world.user(2);
    let mut browser = world.known_browser(user);
    let usual = password(&world, &mut browser, 2, "a wrong password");
    let unknown = password(&world, &mut browser, 9, "a wrong password");
    let end = world.at(600);
    world.ban(user, Some(end));
    let mut browser = world.known_browser(user);
    let wrong = password(&world, &mut browser, 2, "a wrong password");
    assert_eq!(wrong.code(), (401, "invalid_credentials"));
    for other in [&usual, &unknown] {
        assert_eq!(wrong.code(), other.code());
        assert_eq!(wrong.body["title"], other.body["title"]);
    }
    let correct = password(&world, &mut browser, 2, PASSWORD);
    assert_disabled(&correct, Some(&json!(end)));
    assert_eq!(world.ports.store.session_count(user), 0);
}

/// Gives the challenge and the token of the last message that confirms a device (SES-11).
fn confirmation(world: &World) -> (String, String) {
    let messages = world.messages();
    let Some(OutboundEmail::DeviceConfirmation(message)) = messages.last() else {
        panic!("{messages:?}");
    };
    let query = message.link.split_once('?').unwrap().1;
    let value = |name: &str| {
        let mut pairs = query.split('&').filter_map(|pair| pair.split_once('='));
        pairs.find(|(key, _)| *key == name).unwrap().1.to_owned()
    };
    (value("challenge"), value("token"))
}

/// Opens the link that confirms the device.
fn confirm(world: &World, browser: &mut Browser, challenge: &str, token: &str) -> Answer {
    let path = format!("/v1/challenges/{challenge}/verify");
    let body = json!({"method": "device_confirmation", "token": token});
    browser.post(world, &path, &body)
}

/// The gate of the ban comes after the confirmation of the device (SES-11). Thus a person who has
/// only the password does not learn about the ban.
#[test]
fn adm_2_on_an_unknown_browser_a_banned_user_first_confirms_the_device() {
    let world = World::new();
    let (user, banned) = (world.user(2), world.user(3));
    let end = world.at(60);
    world.ban(banned, Some(end));
    let mut answers = Vec::new();
    for (n, id) in [(2, user), (3, banned)] {
        let mut browser = Browser::new(id);
        let started = password(&world, &mut browser, n, PASSWORD);
        assert_eq!(started.status, 200, "{started:?}");
        assert_eq!(started.body["status"], "challenge_required", "{started:?}");
        assert_eq!(world.ports.store.session_count(id), 0);
        let (challenge, token) = confirmation(&world);
        let confirmed = confirm(&world, &mut browser, &challenge, &token);
        let mut first = started.body;
        assert_eq!(first["challenge"]["id"].take(), json!(challenge));
        answers.push((first, confirmed));
    }
    let [(usual, signed_in), (first, refused)] = answers.as_slice() else {
        panic!("{answers:?}");
    };
    // The first answer does not show the ban.
    assert_eq!(first, usual);
    assert_eq!(signed_in.status, 200, "{signed_in:?}");
    assert_eq!(signed_in.body["status"], "complete", "{signed_in:?}");
    assert_disabled(refused, Some(&json!(end)));
    assert_eq!(world.ports.store.session_count(user), 1);
    assert_eq!(world.ports.store.session_count(banned), 0);
}

/// With no ban, the same request completes the sign-in. The end of the ban does not open the
/// confirmation again (SES-11).
#[test]
fn adm_2_a_ban_ends_an_open_confirmation_of_the_device() {
    for banned in [false, true] {
        let world = World::new();
        let mut admin = world.administrator(1, &["admin"]);
        let user = world.user(2);
        let mut browser = Browser::new(user);
        let started = password(&world, &mut browser, 2, PASSWORD);
        assert_eq!(started.status, 200, "{started:?}");
        let (challenge, token) = confirmation(&world);
        if banned {
            assert_eq!(admin.ban(&world, user, &reason()).code(), DONE);
            assert_eq!(admin.unban(&world, user).code(), DONE);
        }
        let confirmed = confirm(&world, &mut browser, &challenge, &token);
        let expected = if banned {
            (410, "challenge_consumed")
        } else {
            (200, "")
        };
        assert_eq!(confirmed.code(), expected, "{confirmed:?}");
        let sessions = world.ports.store.session_count(user);
        assert_eq!(sessions, usize::from(!banned));
    }
}

/// Makes sure that the answer has the end time of the ban, and that it does not have the reason.
fn assert_disabled(answer: &Answer, until: Option<&Value>) {
    assert_eq!(answer.code(), DISABLED, "{answer:?}");
    assert_eq!(answer.body.get("disabled_until"), until);
    let text = answer.body.to_string();
    assert!(
        !text.contains("private note") && !text.contains("reason"),
        "{text}"
    );
}

#[test]
fn adm_2_the_email_link_and_the_provider_give_account_disabled_to_a_banned_user() {
    let world = World::new();
    let user = world.user(2);
    world.link_github(user);
    let mut linked = world.known_browser(user);
    let answer = provider(&world, &mut linked);
    let location = answer.location.clone().unwrap();
    assert!(location.contains("/welcome"), "{answer:?}");
    assert!(linked.is_signed_in(&world), "{answer:?}");

    world.ban(user, None);
    let mut browser = world.known_browser(user);
    assert_disabled(&email_link(&world, &mut browser, 2), None);
    let mut browser = world.known_browser(user);
    let answer = provider(&world, &mut browser);
    let location = answer.location.clone().unwrap();
    assert!(location.contains("/oops"), "{answer:?}");
    assert!(location.contains("account_disabled"), "{answer:?}");
    assert!(!location.contains("private"), "{answer:?}");
    assert_eq!(world.ports.store.session_count(user), 0);
}

/// The ban comes before the second factor. Thus a banned user gets no challenge.
#[test]
fn adm_2_a_banned_user_who_must_have_a_second_factor_gets_account_disabled_and_no_challenge() {
    let world = World::new();
    let user = world.user(2);
    world.give(user, &["support"]);
    world.ban(user, None);
    let mut browser = world.known_browser(user);
    let answer = password(&world, &mut browser, 2, PASSWORD);
    assert_disabled(&answer, None);
    assert!(world.ports.store.challenges().is_empty());
}

#[test]
fn adm_2_an_email_link_with_a_wrong_token_gives_the_usual_error_to_a_banned_user() {
    let world = World::new();
    let user = world.user(2);
    let token = format!("pqas_{}", "A".repeat(43));
    let mut browser = world.known_browser(user);
    let usual = complete_link(&world, &mut browser, &token);
    world.ban(user, None);
    let mut browser = world.known_browser(user);
    let banned = complete_link(&world, &mut browser, &token);
    assert_eq!(banned.code(), usual.code());
    assert_ne!(banned.code(), DISABLED);
}

#[test]
fn adm_2_a_ban_ends_at_its_end_time_with_no_maintenance_call() {
    let world = World::new();
    let user = world.user(2);
    world.ban(user, Some(world.at(60)));
    world.advance(59);
    let mut browser = world.known_browser(user);
    let answer = password(&world, &mut browser, 2, PASSWORD);
    assert_eq!(answer.code(), DISABLED);
    world.advance(1);
    let answer = password(&world, &mut browser, 2, PASSWORD);
    assert_eq!(answer.status, 200, "{answer:?}");
    assert_eq!(answer.body["status"], "complete");
    // A ban that ended is not in a response, and a person cannot end it again.
    let mut admin = world.administrator(1, &["admin"]);
    let one = admin.get(&world, &world::user_path(user));
    assert_eq!(one.body["user"].get("ban"), None);
    assert_eq!(admin.unban(&world, user).code(), NOT_FOUND);
}

#[test]
fn adm_2_a_second_ban_replaces_the_first_one() {
    let world = World::new();
    let mut admin = world.administrator(1, &["admin"]);
    let user = world.user(2);
    let first = json!({"reason": "first", "expires_at": world.at(60)});
    assert_eq!(admin.ban(&world, user, &first).code(), DONE);
    world.advance(5);
    assert_eq!(admin.ban(&world, user, &reason()).code(), DONE);
    let ban = world.stored(user).ban.unwrap();
    assert_eq!((ban.reason.as_str(), ban.expires_at), (REASON, None));
    assert_eq!(ban.created_at, world.now());
    assert_eq!(world.admin_events().len(), 2);
}

#[test]
fn adm_2_a_ban_that_is_not_valid_writes_nothing() {
    let world = World::new();
    let mut admin = world.administrator(1, &["admin"]);
    let user = world.user(2);
    let long = "é".repeat(501);
    for (reason, code) in [
        ("", "required"),
        ("  \n", "required"),
        ("a\0b", "invalid"),
        (&long, "too_long"),
    ] {
        let answer = admin.ban(&world, user, &json!({"reason": reason}));
        assert_eq!(answer.field(), ("reason", code));
    }
    for seconds in [-1, 0] {
        let body = json!({"reason": "r", "expires_at": world.at(seconds)});
        let answer = admin.ban(&world, user, &body);
        assert_eq!(answer.field(), ("expires_at", "too_early"));
    }
    let missing = admin.ban(&world, user, &json!({}));
    assert_eq!(missing.code(), (422, "validation_failed"));
    assert_eq!(world.stored(user).ban, None);
    let body = json!({"reason": "é".repeat(499) + "\n", "expires_at": world.at(1)});
    assert_eq!(admin.ban(&world, user, &body).code(), DONE);
}

#[test]
fn adm_2_an_administrator_cannot_ban_the_own_account() {
    let world = World::new();
    let mut admin = world.administrator(1, &["admin"]);
    let own = admin.user;
    assert_eq!(admin.ban(&world, own, &reason()).code(), CONFLICT);
    assert_eq!(admin.unban(&world, own).code(), CONFLICT);
    assert_eq!(world.stored(own).ban, None);
    assert!(admin.is_signed_in(&world));
    assert_eq!(world.admin_events().len(), 0);
}

/// Creates a key of the user of `browser`.
fn key(world: &World, browser: &mut Browser) -> String {
    let body = json!({"name": "ci", "scopes": ["project:read"]});
    let answer = browser.post(world, "/v1/api-keys", &body);
    assert_eq!(answer.status, 200, "{answer:?}");
    answer.body["secret"].as_str().unwrap().to_owned()
}

#[test]
fn adm_2_an_api_key_of_a_banned_user_stops_and_operates_again_after_the_ban() {
    let world = World::new();
    let mut admin = world.administrator(1, &["admin"]);
    let user = world.user(2);
    let mut browser = world.session(user, Proof::One);
    let key = key(&world, &mut browser);
    let identity = |world: &World| world.with_key(&Method::GET, "/v1/identity", &key, &json!({}));
    assert_eq!(identity(&world).status, 200);
    let body = json!({"reason": REASON, "expires_at": world.at(60)});
    assert_eq!(admin.ban(&world, user, &body).code(), DONE);
    let refused = identity(&world);
    assert_eq!(refused.code(), (401, "unauthenticated"), "{refused:?}");
    assert!(!refused.body.to_string().contains("private note"));
    world.advance(60);
    assert_eq!(identity(&world).status, 200);
    assert_eq!(admin.ban(&world, user, &reason()).code(), DONE);
    assert_eq!(identity(&world).status, 401);
    assert_eq!(admin.unban(&world, user).code(), DONE);
    assert_eq!(identity(&world).status, 200);
}

/// The sign-in examines the account one time before the write of the session, and one time after
/// it. `reads` gives the reads that fail.
#[test]
fn adm_2_if_the_server_cannot_read_the_ban_it_refuses_the_sign_in() {
    for reads in [&[true][..], &[false, true]] {
        let world = World::new();
        let user = world.user(2);
        let mut browser = world.known_browser(user);
        world.racing.fail_bans(reads);
        let answer = password(&world, &mut browser, 2, PASSWORD);
        assert!(answer.status >= 500, "{reads:?}: {answer:?}");
        assert_eq!(world.ports.store.session_count(user), 0, "{reads:?}");
    }
}

#[test]
fn adm_2_a_sign_in_at_the_same_time_as_the_ban_leaves_no_session() {
    let world = World::new();
    let user = world.user(2);
    let mut browser = world.known_browser(user);
    // The ban comes after the gate of the sign-in, and before the write of the session.
    let now = world.now();
    world
        .racing
        .after_ban_read(move |store| world::ban(store, user, now, None));
    let answer = password(&world, &mut browser, 2, PASSWORD);
    assert_disabled(&answer, None);
    assert_eq!(world.ports.store.session_count(user), 0);
    assert!(!browser.is_signed_in(&world));
}

/// A session can exist for a short time during a ban: a request wrote it at the same time as the
/// ban. No step-up and no handoff makes a better session from it.
#[test]
fn adm_2_a_step_up_and_a_handoff_of_a_banned_user_give_account_disabled() {
    let world = World::new();
    let user = world.user(2);
    let end = world.at(600);
    world.ban(user, Some(end));
    let mut browser = world.session(user, Proof::One);
    let body = json!({"method": "password", "password": "a wrong password"});
    let wrong = browser.post(&world, "/v1/reauthenticate", &body);
    assert_ne!(wrong.code(), DISABLED);
    let body = json!({"method": "password", "password": PASSWORD});
    let answer = browser.post(&world, "/v1/reauthenticate", &body);
    assert_disabled(&answer, Some(&json!(end)));

    let body = json!({"code_challenge": CHALLENGE, "code_challenge_method": "S256"});
    let start = browser.post(&world, "/v1/handoff", &body);
    assert_eq!(start.status, 200, "{start:?}");
    let body = json!({"code": start.body["code"], "code_verifier": VERIFIER});
    let answer = Browser::new(user).post(&world, "/v1/handoff/exchange", &body);
    assert_disabled(&answer, Some(&json!(end)));
    assert_eq!(world.ports.store.session_count(user), 1);
}

#[test]
fn adm_2_an_unknown_user_has_no_ban_and_the_purge_of_the_administrator_keeps_the_ban() {
    let world = World::new();
    let mut admin = world.administrator(1, &["admin"]);
    let mut other = world.administrator(3, &["admin"]);
    let user = world.user(2);
    assert_eq!(admin.unban(&world, user).code(), NOT_FOUND);
    assert_eq!(admin.ban(&world, user, &reason()).code(), DONE);
    world.delete(admin.user);
    let purged = now_or_never(world.ports.store.purge_user(admin.user));
    assert_eq!(purged.unwrap(), Ok(true));
    let one = other.get(&world, &world::user_path(user));
    assert_eq!(one.body["user"]["ban"]["reason"], REASON);
    assert_eq!(one.body["user"]["ban"].get("banned_by"), None);
}
