//! The step-up through a provider: `POST /v1/reauthenticate/oauth/{provider}` and the
//! callback (SES-5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;

use http::Method;
use http::header::{AUTHORIZATION, SET_COOKIE};
use pqauth_core::route::{RateClass, Requirement};
use pqauth_core::session::{AuthMethod, SESSION_COOKIE, Session, SessionStore as _, Strength};
use pqauth_core::sessions::{require, rotate_token};
use pqauth_core::user::UserStore as _;
use pqauth_core::{Caller, Cx};
use pqauth_credentials::store::{CredentialStore as _, StoredPassword};
use pqauth_credentials::{Credentials, CredentialsConfig};
use pqauth_crypto::password::PasswordHash;
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_passwordless::{Passwordless, PasswordlessConfig};
use pqauth_types::{Email, Secret, Timestamp, UserId};
use serde_json::json;
use world::{Browser, GITHUB_USER, Sent, WELCOME, World, error_page, location, oops, problem, run};

const START: &str = "/v1/reauthenticate/oauth/github";

const FLOW: &str = "__Host-pqauth.oauth";

const MINUTE: Duration = Duration::from_mins(1);

fn body() -> String {
    json!({ "redirect_to": "/welcome", "error_redirect_to": "/oops?tab=1#top" }).to_string()
}

/// Signs in the person 5 of GitHub, and waits until the session is not fresh.
fn signed_in(world: &World) -> (UserId, Browser) {
    world.github_with(5, "octo@example.com", true);
    let mut browser = Browser::default();
    assert_eq!(browser.sign_in(world, "github"), WELCOME);
    let user = world.find_user("octo@example.com").unwrap().id;
    world.ports.clock.advance(20 * MINUTE);
    world.idp.take_requests();
    (user, browser)
}

fn start(world: &World, browser: &mut Browser) -> Sent {
    let response = browser.call(world, Method::POST, START, &body());
    assert_eq!(response.status(), 200, "{}", world::json(&response));
    world::sent(&response)
}

/// Does a complete step-up, and gives the target of the redirect.
fn step_up(world: &World, browser: &mut Browser) -> String {
    let sent = start(world, browser);
    location(&browser.come_back(world, "github", sent.get("state")))
}

fn caller(token: &str) -> Caller {
    Caller {
        credential: Some(Secret::new(token.to_owned())),
        ..Caller::default()
    }
}

/// Gives the result of `requirement` for the session of `browser`.
fn satisfies(world: &World, browser: &Browser, requirement: Requirement) -> bool {
    let caller = caller(browser.cookie(SESSION_COOKIE).unwrap());
    let cx = run(Cx::resolve(&world.auth, caller)).unwrap();
    require(&cx, requirement).is_ok()
}

fn session_of(world: &World, browser: &Browser) -> Option<Session> {
    let token = browser.cookie(SESSION_COOKIE).unwrap();
    let digest = token::digest(&SecretToken::parse(TokenKind::Session, token).unwrap());
    let found = run(world.ports.store.find_session(&digest, world.now())).unwrap();
    found.map(|(session, _)| session)
}

fn password() -> StoredPassword {
    StoredPassword {
        hash: PasswordHash::from_phc("$argon2id$v=19$m=8,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo"),
        pepper_version: None,
        updated_at: Timestamp::from_unix_micros(1).unwrap(),
        reset_required_at: None,
    }
}

/// A world with the credentials feature.
fn with_passwords() -> World {
    World::with(
        |_| {},
        |builder, ports| {
            let config = CredentialsConfig::default();
            builder.feature(Credentials::new(config, ports.store.clone()))
        },
    )
}

#[test]
fn ses_5_the_start_gives_the_url_of_the_provider_with_max_age_0() {
    let world = World::new();
    let (_, mut browser) = signed_in(&world);
    let sent = start(&world, &mut browser);
    assert_eq!(sent.endpoint, "https://github.com/login/oauth/authorize");
    assert_eq!(sent.get("max_age"), "0");
    assert_eq!(sent.get("code_challenge_method"), "S256");
    assert!(browser.cookie(FLOW).is_some());
    // A sign-in and a link do not ask for a new authentication.
    assert!(!Browser::default().start(&world, "github").has("max_age"));
}

#[test]
fn ses_5_the_callback_makes_the_session_fresh_at_assurance_1_and_rotates_its_token() {
    let world = World::new();
    let (user, mut browser) = signed_in(&world);
    let before = browser.clone();
    let session = session_of(&world, &browser).unwrap();
    let identity = world.identity("github", "5").unwrap();
    let devices = world.ports.store.devices(user).len();
    let device_cookie = browser.cookie("__Host-pqauth.device").map(str::to_owned);
    assert!(!satisfies(&world, &browser, Requirement::FreshSession));
    let sent = start(&world, &mut browser);
    // The provider gives a different address. The step-up does not write it.
    world.github_with(5, "changed@example.com", true);
    let response = browser.come_back(&world, "github", sent.get("state"));
    assert_eq!(location(&response), WELCOME);

    assert!(satisfies(&world, &browser, Requirement::FreshSession));
    // SES-5: the admin routes must have a second factor.
    assert!(!satisfies(&world, &browser, Requirement::FreshSecondFactor));
    // SES-3: the earlier token stops at once.
    assert!(session_of(&world, &before).is_none());
    let after = session_of(&world, &browser).unwrap();
    assert_eq!(after.id, session.id);
    assert_eq!((after.assurance, after.fresh_assurance), (1, 1));
    assert_eq!(after.authenticated_at, world.now());
    let methods = world.ports.store.session_methods(after.id);
    assert_eq!(methods.len(), 1);
    assert_eq!(methods[0].method, AuthMethod::Provider);
    assert_eq!(methods[0].strength, Strength::Classical);
    assert_eq!(methods[0].at, world.now());
    // The callback signs in no person, and it changes no identity, address or device.
    assert_eq!(world.ports.store.session_count(user), 1);
    assert_eq!(world.identities(user), [identity]);
    assert!(world.find_user("changed@example.com").is_none());
    assert_eq!(world.ports.store.devices(user).len(), devices);
    assert_eq!(
        browser.cookie("__Host-pqauth.device"),
        device_cookie.as_deref()
    );
    assert_eq!(browser.cookie(FLOW), None);
}

#[test]
fn ses_5_a_step_up_flow_works_one_time() {
    let world = World::new();
    let (_, mut browser) = signed_in(&world);
    let sent = start(&world, &mut browser);
    let before = browser.clone();
    let response = browser.come_back(&world, "github", sent.get("state"));
    assert_eq!(location(&response), WELCOME);
    let session = session_of(&world, &browser);
    let mut replay = before;
    let response = replay.come_back(&world, "github", sent.get("state"));
    assert_eq!(location(&response), oops("challenge_consumed"));
    assert_eq!(session_of(&world, &browser), session);
}

#[test]
fn ses_5_a_step_up_flow_completes_only_in_the_browser_that_started_it() {
    let world = World::new();
    let (_, mut browser) = signed_in(&world);
    let sent = start(&world, &mut browser);
    let mut other = Browser::default();
    let response = other.come_back(&world, "github", sent.get("state"));
    assert_eq!(location(&response), error_page("wrong_browser"));
    assert!(other.cookies.is_empty());
    let response = browser.come_back(&world, "github", sent.get("state"));
    assert_eq!(location(&response), WELCOME);
}

#[test]
fn ses_5_an_identity_that_is_not_linked_links_nothing_and_creates_no_user() {
    let world = World::new();
    let (user, mut browser) = signed_in(&world);
    let proof = |browser: &Browser| session_of(&world, browser).unwrap().authenticated_at;
    let before = proof(&browser);
    // The address is the address of the user, and the subject is a different person.
    world.github_with(6, "octo@example.com", true);
    assert_eq!(step_up(&world, &mut browser), oops("invalid_credentials"));
    world.github_with(7, "new@example.com", true);
    assert_eq!(step_up(&world, &mut browser), oops("invalid_credentials"));
    assert_eq!(proof(&browser), before);
    assert!(!satisfies(&world, &browser, Requirement::FreshSession));
    assert_eq!(world.identities(user).len(), 1);
    assert!(world.identity("github", "6").is_none());
    assert!(world.identity("github", "7").is_none());
    assert!(world.find_user("new@example.com").is_none());
}

#[test]
fn ses_5_an_identity_of_a_different_user_does_not_complete_the_step_up() {
    let world = World::new();
    world.github_with(6, "other@example.com", true);
    Browser::default().sign_in(&world, "github");
    let other = world.find_user("other@example.com").unwrap().id;
    let (user, mut browser) = signed_in(&world);
    world.github_with(6, "other@example.com", true);
    let sent = start(&world, &mut browser);
    let before = session_of(&world, &browser);
    let response = browser.come_back(&world, "github", sent.get("state"));
    assert_eq!(location(&response), oops("invalid_credentials"));
    assert_eq!(session_of(&world, &browser), before);
    assert_eq!(world.ports.store.session_count(user), 1);
    assert_eq!(world.ports.store.session_count(other), 1);
    assert_eq!(world.identities(other).len(), 1);
}

/// SES-5, OAC-5: the errors are the errors of a link flow.
#[test]
fn ses_5_a_session_that_was_revoked_or_expired_before_the_callback_changes_nothing() {
    let world = World::new();
    let (user, mut browser) = signed_in(&world);
    let session = session_of(&world, &browser).unwrap().id;
    // A revocation before the callback deletes the flow.
    let sent = start(&world, &mut browser);
    assert!(run(world.ports.store.delete_session(user, session)).unwrap());
    let response = browser.come_back(&world, "github", sent.get("state"));
    assert_eq!(location(&response), error_page("invalid_token"));
    assert_eq!(world.ports.store.session_count(user), 0);

    // A revocation during the request to the provider.
    let mut browser = Browser::default();
    assert_eq!(browser.sign_in(&world, "github"), WELCOME);
    let session = session_of(&world, &browser).unwrap().id;
    let sent = start(&world, &mut browser);
    let store = world.ports.store.clone();
    world.idp.during(GITHUB_USER, move || {
        assert!(run(store.delete_session(user, session)).unwrap());
    });
    let response = browser.come_back(&world, "github", sent.get("state"));
    assert_eq!(location(&response), oops("unauthenticated"));
    assert_eq!(world.ports.store.session_count(user), 0);

    // A session past its limit. The flow is still open.
    let mut browser = world.session_browser(user, 1);
    let day = Duration::from_hours(24);
    world.ports.clock.advance(day.checked_sub(MINUTE).unwrap());
    let sent = start(&world, &mut browser);
    world.ports.clock.advance(2 * MINUTE);
    // The use at the start moved the idle limit, but not the absolute limit of this session.
    let response = browser.come_back(&world, "github", sent.get("state"));
    assert_eq!(location(&response), oops("unauthenticated"));
}

/// The callback reads the token digest of the session. Thus a rotation between the start and
/// the callback does not stop the step-up, and the newest token then stops.
#[test]
fn ses_3_ses_5_a_token_that_rotated_before_the_callback_does_not_work_after_it() {
    let world = World::new();
    let (_, mut browser) = signed_in(&world);
    let sent = start(&world, &mut browser);
    let cx = run(Cx::resolve(
        &world.auth,
        caller(browser.cookie(SESSION_COOKIE).unwrap()),
    ))
    .unwrap();
    let rotated = run(rotate_token(&cx)).unwrap();
    let mut second = browser.clone();
    let value = rotated.token.expose_secret().to_owned();
    second.cookies.get_mut(SESSION_COOKIE).unwrap().0 = value;
    let response = browser.come_back(&world, "github", sent.get("state"));
    assert_eq!(location(&response), WELCOME);
    assert!(satisfies(&world, &browser, Requirement::FreshSession));
    assert!(session_of(&world, &second).is_none());
}

/// SES-3: of two changes at the same time, one wins. The callback then sets no cookie.
#[test]
fn ses_3_ses_5_a_token_that_rotates_during_the_callback_refuses_the_step_up() {
    let world = World::new();
    let (_, mut browser) = signed_in(&world);
    let sent = start(&world, &mut browser);
    let (auth, old) = (
        world.auth.clone(),
        browser.cookie(SESSION_COOKIE).unwrap().to_owned(),
    );
    // The callback reads the session before it reads the identity.
    world.double.before("find_identity", move |_| {
        let cx = run(Cx::resolve(&auth, caller(&old))).unwrap();
        run(rotate_token(&cx)).unwrap();
    });
    let response = browser.come_back(&world, "github", sent.get("state"));
    assert_eq!(location(&response), oops("unauthenticated"));
    let cookies = response.headers().get_all(SET_COOKIE);
    let cookies: Vec<_> = cookies.iter().map(|c| c.to_str().unwrap()).collect();
    assert!(cookies.iter().all(|c| !c.contains("pqs_")), "{cookies:?}");
}

#[test]
fn ses_5_an_account_with_a_password_cannot_use_the_provider() {
    let world = with_passwords();
    let (user, mut browser) = signed_in(&world);
    let sent = start(&world, &mut browser);
    let before = session_of(&world, &browser);
    // The user adds a password between the start and the end.
    run(world.ports.store.create_password(user, &password())).unwrap();
    let response = browser.come_back(&world, "github", sent.get("state"));
    assert_eq!(location(&response), oops("reauthentication_required"));
    assert_eq!(session_of(&world, &browser), before);

    let response = browser.call(&world, Method::POST, START, &body());
    assert_eq!(
        problem(&response),
        (403, "reauthentication_required".into())
    );
    assert_eq!(world::json(&response)["methods"], json!(["password"]));
}

#[test]
fn ses_5_a_client_that_is_not_a_browser_gets_handoff_required() {
    let world = World::new();
    let (_, browser) = signed_in(&world);
    let token = browser.cookie(SESSION_COOKIE).unwrap();
    let mut request = Browser::default().request(Method::POST, START, &body());
    let headers = request.headers_mut();
    headers.remove("origin");
    headers.remove("sec-fetch-site");
    headers.insert(AUTHORIZATION, format!("Bearer {token}").parse().unwrap());
    let response = world.send(request);
    assert_eq!(problem(&response), (403, "handoff_required".into()));
}

#[test]
fn ses_5_the_start_needs_a_session_a_known_provider_and_permitted_targets() {
    let world = World::new();
    let (_, mut browser) = signed_in(&world);
    let response = Browser::default().call(&world, Method::POST, START, &body());
    assert_eq!(problem(&response), (401, "unauthenticated".into()));
    let path = "/v1/reauthenticate/oauth/unknown";
    let response = browser.call(&world, Method::POST, path, &body());
    assert_eq!(problem(&response), (404, "not_found".into()));
    let outside = json!({ "redirect_to": "https://evil.example/", "error_redirect_to": "/b" });
    let response = browser.call(&world, Method::POST, START, &outside.to_string());
    assert_eq!(problem(&response), (422, "validation_failed".into()));
}

#[test]
fn arc_7_ses_5_the_start_has_the_class_credential_as_the_start_of_a_link() {
    let world = World::new();
    let class = |operation: &str| {
        let mut routes = world.auth.routes();
        routes
            .find(|route| route.operation.as_str() == operation)
            .unwrap()
            .rate_class
    };
    assert_eq!(class("oauth_client.start_step_up"), RateClass::Credential);
    assert_eq!(class("oauth_client.link_identity"), RateClass::Credential);
}

/// SES-5: the email link is a method too, and an account with only a provider sees the two.
#[test]
fn ses_5_the_list_of_a_provider_account_with_a_verified_address_has_the_two_weak_methods() {
    let world = World::with(
        |_| {},
        |builder, ports| {
            let config = PasswordlessConfig::default();
            builder.feature(Passwordless::new(config, ports.store.clone()))
        },
    );
    let (_, mut browser) = signed_in(&world);
    let response = browser.call(&world, Method::GET, "/v1/sessions", "");
    assert_eq!(
        problem(&response),
        (403, "reauthentication_required".into())
    );
    let list = world::json(&response)["methods"].clone();
    assert_eq!(list, json!(["email_link", "provider"]));
    assert_eq!(step_up(&world, &mut browser), WELCOME);
    let response = browser.call(&world, Method::GET, "/v1/sessions", "");
    assert_eq!(response.status(), 200);
}

/// A change of the address ends each session, and the flow goes away with the session.
#[test]
fn ses_5_a_change_of_the_address_ends_the_step_up_flow() {
    let world = World::new();
    let (user, mut browser) = signed_in(&world);
    let sent = start(&world, &mut browser);
    let email = Email::new("new@example.com");
    let changed = run(world.ports.store.set_user_email(user, &email, world.now()));
    assert!(changed.unwrap().is_some());
    let response = browser.come_back(&world, "github", sent.get("state"));
    assert_eq!(location(&response), error_page("invalid_token"));
}

#[test]
fn plt_2_ses_5_no_event_and_no_redirect_shows_a_secret_of_the_step_up() {
    let world = World::new();
    let (_, mut browser) = signed_in(&world);
    let sent = start(&world, &mut browser);
    let cookie = browser.cookie(FLOW).unwrap().to_owned();
    let old = browser.cookie(SESSION_COOKIE).unwrap().to_owned();
    let response = browser.come_back(&world, "github", sent.get("state"));
    let target = location(&response);
    let new = browser.cookie(SESSION_COOKIE).unwrap().to_owned();
    let text = format!("{target} {:?}", world.event_list());
    for secret in [sent.get("state"), &cookie, &old, &new, "gho_access"] {
        assert!(!text.contains(secret), "{text}");
    }
}
