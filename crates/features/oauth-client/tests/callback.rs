//! `GET` and `POST /v1/oauth/callback/{provider}`: the end of a sign-in flow (OAC-1, OAC-4,
//! OAC-5, OAC-6, OAC-7, OAC-8, ARC-13, API-5, API-7).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;
use std::sync::{Arc, Mutex};

use http::Method;
use http::header::{AUTHORIZATION, LOCATION, SET_COOKIE};
use pqauth_codec::base64url;
use pqauth_codec::cookie::SameSite;
use pqauth_codec::form::Form;
use pqauth_codec::origin::{Origin, TrustedOrigins};
use pqauth_core::events::{Actor, EventKind, Outcome};
use pqauth_core::hooks::{
    HookDecision, HookError, Hooks, SignInCompleting, UserCreating, UserCreatingChanges,
};
use pqauth_core::ports::{BoxFuture, HttpClientError, OutboundMethod, OutboundResponse, UrlSource};
use pqauth_core::session::{AuthMethod, Strength};
use pqauth_core::user::User;
use pqauth_core::users::{SignUpMode, SignUpSource};
use pqauth_core::{AuthError, ErrorCode};
use pqauth_crypto::digest::pkce_s256;
use pqauth_crypto::seal::{self, SealPurpose};
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_oauth_client::store::{Identity, LinkGuard, OAuthClientStore as _};
use pqauth_testkit::{TestPorts, fixtures};
use pqauth_two_factor::store::{StoredTotp, TotpAlgorithm, TotpStatus, TwoFactorStore as _};
use pqauth_types::{Email, EnrollmentId, IdentityId, UserId};
use serde_json::{Value, json};
use world::{
    Browser, DISCORD_TOKEN, DISCORD_USER, GITHUB_EMAILS, GITHUB_TOKEN, GITHUB_USER, WELCOME, World,
    answer, error_page, location, oops, provider, run,
};

const FLOW: &str = "__Host-pqauth.oauth";
const FLOW_POST: &str = "__Host-pqauth.oauth-post";

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

#[test]
fn oac_1_a_first_sign_in_creates_the_user_and_the_identity_and_a_classical_session() {
    let world = World::new();
    world.github_with(583_231, "Octo@Example.com", true);
    let mut browser = Browser::default();
    assert_eq!(browser.sign_in(&world, "github"), WELCOME);
    let user = world.find_user("octo@example.com").unwrap();
    assert_eq!(user.email, Some(Email::new("Octo@Example.com")));
    assert_eq!(user.email_verified_at, Some(world.now()));
    assert_eq!(user.name.as_deref(), Some("The Octocat"));
    assert_eq!(world.signed_in(&browser), Some(user.id));
    let row = world.identity("github", "583231").unwrap();
    assert_eq!(row.user_id, user.id);
    assert_eq!(row.email, user.email);
    assert!(row.email_verified);
    // SES-4: the session has the method `provider` and the strength `classical`.
    let stored = run(pqauth_core::session::SessionStore::list_sessions(
        &world.ports.store,
        user.id,
        world.now(),
    ))
    .unwrap();
    assert!(stored[0].0.classical);
    assert_eq!(stored[0].0.assurance, 1);
    let methods: Vec<_> = stored[0].1.iter().map(|m| (m.method, m.strength)).collect();
    assert_eq!(methods, [(AuthMethod::Provider, Strength::Classical)]);
    assert!(stored[0].0.persistent);
    // The flow cookie has no more use.
    assert_eq!(browser.cookie(FLOW), None);
}

#[test]
fn oac_1_the_code_exchange_has_the_verifier_of_the_challenge_and_the_client_secret() {
    let world = World::new();
    world.github_with(1, "octo@example.com", true);
    let mut browser = Browser::default();
    let sent = browser.start(&world, "github");
    let response = browser.come_back(&world, "github", sent.get("state"));
    assert_eq!(location(&response), WELCOME);
    let requests = world.idp.take_requests();
    let urls: Vec<&str> = requests.iter().map(|r| r.url.as_str()).collect();
    assert_eq!(urls, [GITHUB_TOKEN, GITHUB_USER, GITHUB_EMAILS]);
    let token = &requests[0];
    assert_eq!(token.method, OutboundMethod::Post);
    let form = Form::parse(&token.body).unwrap();
    assert_eq!(form.get("grant_type"), Some("authorization_code"));
    assert_eq!(form.get("code"), Some("the-code"));
    assert_eq!(form.get("redirect_uri"), Some(sent.get("redirect_uri")));
    assert_eq!(form.get("client_id"), Some("github-client"));
    assert_eq!(form.get("client_secret"), Some("github-secret"));
    let verifier = form.get("code_verifier").unwrap();
    assert_eq!(
        base64url::encode(&pkce_s256(verifier)),
        sent.get("code_challenge")
    );
    assert_eq!(form.fields().len(), 6);
    assert_eq!(header(&token.headers, "accept"), Some("application/json"));
    assert_eq!(
        header(&token.headers, "content-type"),
        Some("application/x-www-form-urlencoded")
    );
    assert_eq!(header(&token.headers, "authorization"), None);
    for request in &requests {
        assert_eq!(request.url_source, UrlSource::Configuration);
        assert_eq!(header(&request.headers, "user-agent"), Some("pqauth"));
    }
    for request in &requests[1..] {
        assert_eq!(request.method, OutboundMethod::Get);
        assert_eq!(
            header(&request.headers, "authorization"),
            Some("Bearer gho_access")
        );
        assert_eq!(request.body, b"");
    }
}

#[test]
fn oac_7_discord_gets_the_secret_in_the_basic_header_and_a_public_client_sends_none() {
    let world = World::new();
    let token = json!({ "access_token": "a", "token_type": "Bearer" });
    world.idp.always(DISCORD_TOKEN, &token);
    let me = json!({ "id": "80351110224678912", "username": "nelly", "email": "n@example.com", "verified": true });
    world.idp.always(DISCORD_USER, &me);
    assert_eq!(Browser::default().sign_in(&world, "discord"), WELCOME);
    assert!(world.identity("discord", "80351110224678912").is_some());
    let requests = world.idp.take_requests();
    assert_eq!(requests.len(), 2);
    // `discord+client:discord%2Bsecret%2F%C3%BC` in standard base64.
    assert_eq!(
        header(&requests[0].headers, "authorization"),
        Some("Basic ZGlzY29yZCtjbGllbnQ6ZGlzY29yZCUyQnNlY3JldCUyRiVDMyVCQw==")
    );
    let form = Form::parse(&requests[0].body).unwrap();
    assert_eq!(form.get("client_secret"), None);
    assert_eq!(form.get("client_id"), None);

    world.generic_with("issuer", "sub-1", "i@example.com", &json!(true));
    let mut browser = Browser::default();
    let sent = browser.start(&world, "issuer");
    let path = format!(
        "/v1/oauth/callback/issuer?code=c&state={}&iss=https%3A%2F%2Fissuer.example",
        sent.get("state")
    );
    assert_eq!(location(&browser.navigate(&world, &path)), WELCOME);
    let requests = world.idp.take_requests();
    assert_eq!(header(&requests[0].headers, "authorization"), None);
    let form = Form::parse(&requests[0].body).unwrap();
    assert_eq!(form.get("client_id"), Some("issuer-client"));
    assert_eq!(form.get("client_secret"), None);
    assert!(form.get("code_verifier").is_some());
}

#[test]
fn oac_5_a_second_sign_in_finds_the_user_by_the_subject_and_not_by_the_address() {
    let world = World::new();
    world.github_with(7, "first@example.com", true);
    Browser::default().sign_in(&world, "github");
    let user = world.find_user("first@example.com").unwrap();
    // The person changed the address at the provider, and it is not verified.
    world.github_with(7, "second@example.com", false);
    world.ports.clock.advance(Duration::from_mins(1));
    let mut browser = Browser::default();
    assert_eq!(browser.sign_in(&world, "github"), WELCOME);
    assert_eq!(world.signed_in(&browser), Some(user.id));
    assert_eq!(world.find_user("second@example.com"), None);
    let rows = world.identities(user.id);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].email, Some(Email::new("second@example.com")));
    assert!(!rows[0].email_verified);
    assert_eq!(rows[0].updated_at, world.now());
    assert!(rows[0].created_at < rows[0].updated_at);
}

#[test]
fn oac_1_a_state_operates_one_time() {
    let world = World::new();
    world.github_with(1, "octo@example.com", true);
    let mut browser = Browser::default();
    let sent = browser.start(&world, "github");
    // A copy of the browser has the same cookies.
    let mut copy = browser.clone();
    let first = browser.come_back(&world, "github", sent.get("state"));
    assert_eq!(location(&first), WELCOME);
    world.idp.take_requests();
    let second = copy.come_back(&world, "github", sent.get("state"));
    assert_eq!(location(&second), oops("challenge_consumed"));
    assert_eq!(world.signed_in(&copy), None);
    assert_eq!(world.idp.take_requests().len(), 0);
    // The browser that completed the flow has no flow cookie.
    let third = browser.come_back(&world, "github", sent.get("state"));
    assert_eq!(location(&third), error_page("wrong_browser"));
}

#[test]
fn oac_1_a_flow_expires_after_10_minutes() {
    let world = World::new();
    world.github_with(1, "octo@example.com", true);
    let (mut in_time, mut late) = (Browser::default(), Browser::default());
    let first = in_time.start(&world, "github");
    let second = late.start(&world, "github");
    let limit = Duration::from_mins(10);
    let last = limit.checked_sub(Duration::from_micros(1)).unwrap();
    world.ports.clock.advance(last);
    let response = in_time.come_back(&world, "github", first.get("state"));
    assert_eq!(location(&response), WELCOME);
    world.idp.take_requests();
    world.ports.clock.advance(Duration::from_micros(1));
    let response = late.come_back(&world, "github", second.get("state"));
    assert_eq!(location(&response), oops("challenge_expired"));
    assert_eq!(world.idp.take_requests().len(), 0);
}

#[test]
fn oac_1_a_callback_in_a_browser_that_did_not_start_the_flow_gives_no_session() {
    let world = World::new();
    world.github_with(1, "attacker@example.com", true);
    let mut attacker = Browser::default();
    let sent = attacker.start(&world, "github");
    // Login CSRF: the victim opens the callback of the attacker.
    let mut victim = Browser::default();
    let response = victim.come_back(&world, "github", sent.get("state"));
    assert_eq!(location(&response), error_page("wrong_browser"));
    assert!(response.headers().get(SET_COOKIE).is_none());
    // The victim also has a flow of its own. Its cookie is for a different flow.
    let own = victim.start(&world, "github");
    let response = victim.come_back(&world, "github", sent.get("state"));
    assert_eq!(location(&response), error_page("wrong_browser"));
    // The flow cookie is not a place for a different token.
    let cookie = (sent.get("state").to_owned(), SameSite::Lax);
    let mut confused = Browser::default();
    confused.cookies.insert(FLOW.into(), cookie);
    let response = confused.come_back(&world, "github", sent.get("state"));
    assert_eq!(location(&response), error_page("wrong_browser"));
    assert_eq!(world.idp.take_requests().len(), 0);
    // The two flows stay open for their own browsers.
    let response = victim.come_back(&world, "github", own.get("state"));
    assert_eq!(location(&response), WELCOME);
    let response = attacker.come_back(&world, "github", sent.get("state"));
    assert_eq!(location(&response), WELCOME);
}

#[test]
fn oac_1_a_state_of_one_provider_is_refused_at_the_callback_of_a_different_provider() {
    let world = World::new();
    let mut browser = Browser::default();
    let sent = browser.start(&world, "github");
    let response = browser.come_back(&world, "discord", sent.get("state"));
    assert_eq!(location(&response), oops("invalid_token"));
    // The code goes to no provider, and the flow is closed.
    assert_eq!(world.idp.take_requests().len(), 0);
    assert_eq!(browser.cookie(FLOW), None);
    let sent = browser.start(&world, "github");
    let copy = browser.clone();
    browser.come_back(&world, "discord", sent.get("state"));
    let response = copy.clone().come_back(&world, "github", sent.get("state"));
    assert_eq!(location(&response), oops("challenge_consumed"));
    // A flow with the cookie of a form provider does not operate at a redirect provider.
    let sent = browser.start(&world, "forms");
    let response = browser.come_back(&world, "github", sent.get("state"));
    assert_eq!(location(&response), error_page("wrong_browser"));
    assert_eq!(world.idp.take_requests().len(), 0);
}

#[test]
fn oac_1_the_issuer_of_the_answer_must_be_the_issuer_of_the_definition() {
    let world = World::new();
    world.generic_with("issuer", "sub-1", "i@example.com", &json!(true));
    for end in [
        "",
        "&iss=",
        "&iss=https%3A%2F%2Fevil.example",
        "&iss=https%3A%2F%2Fissuer.example%2F",
        "&iss=https%3A%2F%2Fevil.example&error=access_denied",
    ] {
        let mut browser = Browser::default();
        let sent = browser.start(&world, "issuer");
        let state = sent.get("state");
        let path = format!("/v1/oauth/callback/issuer?code=c&state={state}{end}");
        let response = browser.navigate(&world, &path);
        assert_eq!(location(&response), oops("invalid_token"), "{end}");
    }
    assert_eq!(world.idp.take_requests().len(), 0);
}

#[test]
fn oac_1_an_error_of_the_provider_is_never_in_the_redirect() {
    let world = World::new();
    for (error, code) in [
        ("access_denied", "permission_denied"),
        ("server_error", "unavailable"),
        ("%3Cscript%3Ealert(1)%3C%2Fscript%3E", "unavailable"),
        ("", "unavailable"),
    ] {
        let mut browser = Browser::default();
        let sent = browser.start(&world, "github");
        let path = format!(
            "/v1/oauth/callback/github?state={}&error={error}&error_description=idp-text&error_uri=https%3A%2F%2Fevil.example&code=c",
            sent.get("state")
        );
        let response = browser.navigate(&world, &path);
        assert_eq!(location(&response), oops(code));
        assert_eq!(world.signed_in(&browser), None);
    }
    assert_eq!(world.idp.take_requests().len(), 0);
}

#[test]
fn oac_1_a_callback_with_no_valid_state_goes_to_the_error_page() {
    let world = World::new();
    let mut browser = Browser::default();
    let state = browser.start(&world, "github").get("state").to_owned();
    for (path, code) in [
        ("github".into(), "invalid_token"),
        ("github?code=c".into(), "invalid_token"),
        ("github?code=c&state=".into(), "invalid_token"),
        ("github?code=c&state=abc".into(), "invalid_token"),
        (
            format!("github?code=c&state=pqc_{}", "A".repeat(43)),
            "invalid_token",
        ),
        (
            format!("github?code=c&state={state}&state={state}"),
            "validation_failed",
        ),
        (format!("gitlab?code=c&state={state}"), "not_found"),
        (format!("forms?code=c&state={state}"), "not_found"),
    ] {
        let response = browser.navigate(&world, &format!("/v1/oauth/callback/{path}"));
        assert_eq!(location(&response), error_page(code), "{path}");
        assert!(response.headers().get(SET_COOKIE).is_none());
    }
    // The flow is still open.
    world.github_with(1, "octo@example.com", true);
    let response = browser.come_back(&world, "github", &state);
    assert_eq!(location(&response), WELCOME);
}

#[test]
fn oac_1_a_callback_with_no_valid_code_closes_the_flow() {
    let world = World::new();
    for code in ["", "&code=", &format!("&code={}", "a".repeat(4097))] {
        let mut browser = Browser::default();
        let sent = browser.start(&world, "github");
        let path = format!(
            "/v1/oauth/callback/github?state={}{code}",
            sent.get("state")
        );
        let response = browser.navigate(&world, &path);
        assert_eq!(location(&response), oops("invalid_token"));
        assert_eq!(browser.cookie(FLOW), None);
    }
    assert_eq!(world.idp.take_requests().len(), 0);
}

#[test]
fn oac_1_a_challenge_of_a_different_purpose_is_not_a_state() {
    use pqauth_core::challenge::ChallengeStore as _;
    let world = World::new();
    let mut browser = Browser::default();
    let sent = browser.start(&world, "github");
    // The digest of the state is the digest of a challenge with no flow row.
    let mut challenge = world.ports.store.challenges().remove(0);
    let parsed = pqauth_crypto::token::generate(
        pqauth_crypto::token::TokenKind::OneTime,
        &pqauth_testkit::FakeEntropy::with_seed(77),
    )
    .unwrap();
    challenge.id = pqauth_types::ChallengeId::new(world.now(), [9; 10]).unwrap();
    challenge.secret_digest = Some(pqauth_crypto::token::digest(&parsed));
    run(world.ports.store.create_challenge(&challenge)).unwrap();
    let response = browser.come_back(&world, "github", parsed.expose_secret());
    assert_eq!(location(&response), error_page("invalid_token"));
    assert_ne!(sent.get("state"), parsed.expose_secret());
}

#[test]
fn oac_1_the_server_does_not_follow_a_redirect_of_the_provider() {
    let world = World::new();
    let redirect = OutboundResponse {
        status: 302,
        headers: vec![("location".into(), "https://evil.example/token".into())],
        body: Vec::new(),
    };
    for url in [GITHUB_TOKEN, GITHUB_USER, GITHUB_EMAILS] {
        world.idp.take_requests();
        world.idp.next(url, Ok(redirect.clone()));
        assert_eq!(
            Browser::default().sign_in(&world, "github"),
            oops("unavailable")
        );
        let requests = world.idp.take_requests();
        assert_eq!(requests.last().unwrap().url, url);
    }
    assert_eq!(world.identity("github", "583231"), None);
}

#[test]
fn oac_1_a_wrong_answer_of_the_provider_gives_one_error_code_and_no_user() {
    let world = World::new();
    let large = OutboundResponse {
        status: 200,
        headers: Vec::new(),
        body: vec![b' '; 256 * 1024 + 1],
    };
    let refused = json!({ "error": "bad_verification_code", "error_description": "idp-text" });
    for (url, wrong, code) in [
        (GITHUB_TOKEN, Err(HttpClientError::Timeout), "unavailable"),
        (GITHUB_TOKEN, Ok(large.clone()), "unavailable"),
        (GITHUB_TOKEN, Ok(answer(500, &json!({}))), "unavailable"),
        (GITHUB_TOKEN, Ok(answer(200, &refused)), "invalid_token"),
        (
            GITHUB_USER,
            Err(HttpClientError::ResponseTooLarge),
            "unavailable",
        ),
        (GITHUB_USER, Ok(large), "unavailable"),
        (
            GITHUB_USER,
            Ok(answer(401, &json!({ "id": 1 }))),
            "unavailable",
        ),
        (
            GITHUB_USER,
            Ok(answer(200, &json!({ "id": 1.5 }))),
            "unavailable",
        ),
        (
            GITHUB_USER,
            Ok(answer(200, &json!({ "login": "x" }))),
            "unavailable",
        ),
        (GITHUB_EMAILS, Ok(answer(403, &json!([]))), "unavailable"),
    ] {
        world.ports.clock.advance(Duration::from_mins(1));
        world.idp.next(url, wrong);
        let mut browser = Browser::default();
        assert_eq!(browser.sign_in(&world, "github"), oops(code), "{url}");
        assert_eq!(world.signed_in(&browser), None);
        assert_eq!(browser.cookie(FLOW), None);
    }
}

#[test]
fn oac_8_a_person_with_no_verified_address_is_refused_by_default() {
    let world = World::new();
    let primary = |email: &str, verified: Value| json!([{ "email": email, "primary": true, "verified": verified }]);
    for (emails, code) in [
        (json!([]), "email_required"),
        (primary("not an address", json!(true)), "email_required"),
        (
            primary("octo@example.com", json!(false)),
            "email_not_verified",
        ),
        (
            primary("octo@example.com", json!("true")),
            "email_not_verified",
        ),
        (
            json!([{ "email": "octo@example.com", "primary": true }]),
            "email_not_verified",
        ),
    ] {
        world.github(5, &emails);
        let mut browser = Browser::default();
        assert_eq!(browser.sign_in(&world, "github"), oops(code), "{emails}");
        assert_eq!(world.signed_in(&browser), None);
    }
    assert_eq!(world.identity("github", "5"), None);
    let failed: Vec<_> = world
        .event_list()
        .into_iter()
        .filter(|event| event.kind == EventKind::SignIn)
        .collect();
    assert_eq!(failed.len(), 5);
    for event in failed {
        assert_eq!(event.outcome, Outcome::Failure);
        assert_eq!(event.method, Some(AuthMethod::Provider));
        assert_eq!(event.subject, None);
    }
}

#[test]
fn oac_8_without_require_email_the_user_has_no_address_and_no_false_address() {
    let world = World::configured(|config| provider(config, "github").require_email = false);
    let mut browser = Browser::default();
    assert_eq!(browser.sign_in(&world, "github"), WELCOME);
    let user = run(pqauth_core::user::UserStore::find_user(
        &world.ports.store,
        world.signed_in(&browser).unwrap(),
    ))
    .unwrap()
    .unwrap();
    assert_eq!((user.email, user.email_verified_at), (None, None));
    // An address that is not verified stays on the identity. It does not reserve the address.
    world.github_with(6, "victim@example.com", false);
    let mut browser = Browser::default();
    assert_eq!(browser.sign_in(&world, "github"), WELCOME);
    assert_eq!(world.find_user("victim@example.com"), None);
    let row = world.identity("github", "6").unwrap();
    assert_eq!(row.email, Some(Email::new("victim@example.com")));
    assert!(!row.email_verified);
    assert_eq!(world.signed_in(&browser), Some(row.user_id));
}

#[test]
fn oac_5_a_sign_in_links_to_an_account_only_with_the_three_conditions() {
    for (trusted, verified, local) in [
        (false, true, true),
        (true, true, false),
        (false, true, false),
    ] {
        let world = World::configured(|config| {
            let github = provider(config, "github");
            github.trusted = trusted;
            github.require_email = false;
        });
        let user = world.user(1, local);
        world.github_with(5, "USER1@example.com", verified);
        let mut browser = Browser::default();
        assert_eq!(
            browser.sign_in(&world, "github"),
            oops("account_link_required")
        );
        assert_eq!(world.signed_in(&browser), None);
        assert_eq!(world.identities(user), []);
        let events = world.event_list();
        let failed = events.iter().find(|e| e.kind == EventKind::SignIn).unwrap();
        assert_eq!(failed.subject, Some(user.into()));
        assert_eq!(failed.outcome, Outcome::Failure);
    }
    // The third condition: the provider states that the address is verified.
    let world = World::configured(|config| provider(config, "github").trusted = true);
    let user = world.user(1, true);
    world.github_with(5, "USER1@example.com", false);
    let target = Browser::default().sign_in(&world, "github");
    assert_eq!(target, oops("email_not_verified"));
    assert_eq!(world.identities(user), []);
    let world = World::configured(|config| provider(config, "github").trusted = true);
    let user = world.user(1, true);
    world.github_with(5, "USER1@example.com", true);
    let mut browser = Browser::default();
    assert_eq!(browser.sign_in(&world, "github"), WELCOME);
    assert_eq!(world.signed_in(&browser), Some(user));
    assert_eq!(world.identities(user).len(), 1);
    let events = world.event_list();
    let linked = events
        .iter()
        .find(|event| event.kind == EventKind::IdentityLinked)
        .unwrap();
    assert_eq!(linked.subject, Some(user.into()));
    assert_eq!(linked.actor, Actor::User(user));
    assert_eq!(linked.outcome, Outcome::Success);
}

#[test]
fn oac_5_the_store_examines_the_address_again_when_it_writes_the_link() {
    let world = World::configured(|config| provider(config, "github").trusted = true);
    let user = world.user(1, true);
    world.github_with(5, "user1@example.com", true);
    // The user changes the address after the server reads it.
    world.double.before("link_identity", move |store| {
        store.insert_user(User {
            id: user,
            email: Some(Email::new("changed@example.com")),
            email_verified_at: None,
            name: None,
        });
    });
    let mut browser = Browser::default();
    assert_eq!(
        browser.sign_in(&world, "github"),
        oops("account_link_required")
    );
    assert_eq!(world.identities(user), []);
    assert_eq!(world.signed_in(&browser), None);
}

/// Makes the row of a callback at the same time.
fn identity(world: &World, n: u8, user: UserId, subject: &str) -> Identity {
    Identity {
        id: IdentityId::new(world.now(), [n; 10]).unwrap(),
        user_id: user,
        provider: "github".into(),
        subject: subject.into(),
        email: None,
        email_verified: false,
        tokens: None,
        created_at: world.now(),
        updated_at: world.now(),
    }
}

/// Writes a user with the identity `subject` before the next call of `method`.
fn other_callback(world: &World, method: &'static str, n: u8, email: Option<&str>, subject: &str) {
    let user = fixtures::user_id(n);
    let row = identity(world, n, user, subject);
    let user = User {
        id: user,
        email: email.map(Email::new),
        email_verified_at: email.map(|_| world.now()),
        name: None,
    };
    let at = world.now();
    world.double.before(method, move |store| {
        run(store.create_user_with_identity(&user, &row, &[], at)).unwrap();
    });
}

#[test]
fn oac_5_two_first_sign_ins_at_the_same_time_give_one_user() {
    let world = World::new();
    world.github_with(5, "octo@example.com", true);
    let email = Some("octo@example.com");
    other_callback(&world, "create_user_with_identity", 9, email, "5");
    let mut browser = Browser::default();
    assert_eq!(browser.sign_in(&world, "github"), WELCOME);
    let user = fixtures::user_id(9);
    assert_eq!(world.signed_in(&browser), Some(user));
    // The second callback writes its own answer on the row.
    let rows = world.identities(user);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].email, email.map(Email::new));
    assert!(rows[0].tokens.is_some());
}

#[test]
fn oac_5_a_first_sign_in_that_completes_between_the_two_searches_gives_one_user() {
    for trusted in [false, true] {
        let world = World::configured(|config| provider(config, "github").trusted = trusted);
        world.github_with(5, "octo@example.com", true);
        // The other callback commits after the search for the identity, and before the search
        // for the address. Then the address belongs to the user of the same person.
        let email = Some("octo@example.com");
        other_callback(&world, "find_user_by_email", 9, email, "5");
        let mut browser = Browser::default();
        assert_eq!(browser.sign_in(&world, "github"), WELCOME, "{trusted}");
        let user = fixtures::user_id(9);
        assert_eq!(world.signed_in(&browser), Some(user));
        assert_eq!(world.identities(user).len(), 1);
        let events = world.event_list();
        let linked = events.iter().any(|e| e.kind == EventKind::IdentityLinked);
        assert!(!linked, "the second callback makes no link");
    }
}

#[test]
fn oac_5_the_server_looks_for_the_identity_again_before_it_refuses_a_person() {
    use pqauth_core::user::UserStore as _;
    // Each case stops at a different refusal. The other request commits the identity just
    // after the first search.
    for (email, verified, deleted) in [("gone@example.com", true, true), ("", false, false)] {
        let world = World::new();
        if deleted {
            let gone = fixtures::user_id(3);
            world.ports.store.insert_user(User {
                id: gone,
                email: Some(Email::new(email)),
                email_verified_at: Some(world.now()),
                name: None,
            });
            run(world.ports.store.delete_user(gone, world.now())).unwrap();
        }
        world.github_with(5, email, verified);
        world.double.before("find_identity", |_| {});
        other_callback(&world, "find_identity", 9, None, "5");
        let mut browser = Browser::default();
        assert_eq!(browser.sign_in(&world, "github"), WELCOME, "{email}");
        assert_eq!(world.signed_in(&browser), Some(fixtures::user_id(9)));
        let events = world.event_list();
        assert!(events.iter().all(|event| event.outcome == Outcome::Success));
    }
}

#[test]
fn oac_5_an_address_that_is_not_verified_does_not_show_if_an_account_exists() {
    use pqauth_core::user::UserStore as _;
    for require_email in [true, false] {
        let mut answers = Vec::new();
        for account in ["none", "live", "deleted"] {
            let world = World::configured(|config| {
                let github = provider(config, "github");
                github.trusted = true;
                github.require_email = require_email;
            });
            if account != "none" {
                let user = world.user(1, true);
                if account == "deleted" {
                    run(world.ports.store.delete_user(user, world.now())).unwrap();
                }
            }
            for method in ["find_user_by_email", "find_deleted_user_by_email"] {
                let before = |_: &pqauth_testkit::MemoryStore| panic!("a search for the address");
                world.double.before(method, before);
            }
            world.github_with(5, "user1@example.com", false);
            let mut browser = Browser::default();
            let sent = browser.start(&world, "github");
            let response = browser.come_back(&world, "github", sent.get("state"));
            let names: Vec<&String> = browser.cookies.keys().collect();
            answers.push((location(&response), format!("{names:?}")));
            let row = world.identity("github", "5");
            assert_eq!(row.is_none(), require_email);
            if let Some(row) = row {
                assert_eq!(row.email, Some(Email::new("user1@example.com")));
                assert!(!row.email_verified);
                assert_ne!(row.user_id, fixtures::user_id(1));
                let user = run(world.ports.store.find_user(row.user_id)).unwrap();
                assert_eq!(user.unwrap().email, None);
            }
        }
        let expected = if require_email {
            oops("email_not_verified")
        } else {
            WELCOME.into()
        };
        assert_eq!(answers[0].0, expected);
        assert_eq!(answers[0], answers[1]);
        assert_eq!(answers[0], answers[2]);
    }
}

#[test]
fn oac_8_an_identity_that_exists_signs_in_also_with_no_address() {
    let world = World::new();
    world.github_with(5, "octo@example.com", true);
    Browser::default().sign_in(&world, "github");
    let user = world.find_user("octo@example.com").unwrap();
    // The provider gives no address now, and the configuration has `require_email`.
    world.github(5, &json!([]));
    let mut browser = Browser::default();
    assert_eq!(browser.sign_in(&world, "github"), WELCOME);
    assert_eq!(world.signed_in(&browser), Some(user.id));
    assert_eq!(world.identity("github", "5").unwrap().email, None);
    assert_eq!(world.find_user("octo@example.com"), Some(user));
}

#[test]
fn crd_1_the_address_of_a_provider_gets_the_form_of_the_kernel() {
    let world = World::new();
    world.github_with(5, " ada@b\u{fc}cher.example ", true);
    let mut browser = Browser::default();
    assert_eq!(browser.sign_in(&world, "github"), WELCOME);
    let address = Email::new("ada@xn--bcher-kva.example");
    let user = world.find_user(address.as_str()).unwrap();
    assert_eq!(user.email, Some(address.clone()));
    let row = world.identity("github", "5").unwrap();
    assert_eq!(row.email, Some(address));
}

#[test]
fn oac_5_a_sign_up_with_the_address_of_a_concurrent_sign_up_is_refused() {
    let world = World::new();
    world.github_with(5, "octo@example.com", true);
    let email = Some("octo@example.com");
    // The same address, but a different person at the provider.
    other_callback(&world, "create_user_with_identity", 9, email, "6");
    let mut browser = Browser::default();
    assert_eq!(
        browser.sign_in(&world, "github"),
        oops("account_link_required")
    );
    assert_eq!(world.signed_in(&browser), None);
    assert_eq!(world.identity("github", "5"), None);
}

#[test]
fn oac_5_two_implicit_links_at_the_same_time_give_one_identity() {
    let world = World::configured(|config| provider(config, "github").trusted = true);
    let user = world.user(1, true);
    world.github_with(5, "user1@example.com", true);
    let row = identity(&world, 3, user, "5");
    world.double.before("link_identity", move |store| {
        let email = Email::new("user1@example.com");
        assert!(run(store.link_identity(&row, &[], LinkGuard::VerifiedEmail(&email))).unwrap());
    });
    let mut browser = Browser::default();
    assert_eq!(browser.sign_in(&world, "github"), WELCOME);
    assert_eq!(world.signed_in(&browser), Some(user));
    assert_eq!(world.identities(user).len(), 1);
}

#[test]
fn oac_5_a_sign_in_during_an_unlink_gives_no_session() {
    let world = World::new();
    world.github_with(5, "octo@example.com", true);
    Browser::default().sign_in(&world, "github");
    let row = world.identity("github", "5").unwrap();
    world.double.before("update_identity", move |store| {
        assert!(run(store.delete_identity(row.user_id, row.id, None)).unwrap());
    });
    let mut browser = Browser::default();
    assert_eq!(
        browser.sign_in(&world, "github"),
        oops("account_link_required")
    );
    assert_eq!(world.signed_in(&browser), None);
}

#[test]
fn crd_1_the_address_or_the_identity_of_a_deleted_user_gives_no_new_user() {
    use pqauth_core::user::UserStore as _;
    let world = World::new();
    world.github_with(5, "octo@example.com", true);
    Browser::default().sign_in(&world, "github");
    let user = world.find_user("octo@example.com").unwrap().id;
    run(world.ports.store.delete_user(user, world.now())).unwrap();
    for (subject, email) in [(5, "other@example.com"), (6, "octo@example.com")] {
        world.github_with(subject, email, true);
        let mut browser = Browser::default();
        assert_eq!(
            browser.sign_in(&world, "github"),
            oops("account_link_required")
        );
        assert_eq!(world.signed_in(&browser), None);
    }
    assert_eq!(world.find_user("other@example.com"), None);
    let events = world.event_list();
    let found: Vec<_> = events
        .iter()
        .filter(|event| event.kind == EventKind::SignUpForDeletedAccount)
        .collect();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].subject, Some(user.into()));
}

#[test]
fn arc_13_a_closed_server_accepts_only_a_person_with_an_identity() {
    for mode in [SignUpMode::Closed, SignUpMode::InvitationOnly] {
        let ports = TestPorts::new();
        let open = World::on_ports(ports.clone(), |_| {}, |builder, _| builder);
        open.github_with(5, "octo@example.com", true);
        Browser::default().sign_in(&open, "github");
        let world = World::on_ports(ports, |_| {}, |builder, _| builder.sign_up_mode(mode));
        world.github_with(6, "new@example.com", true);
        let mut browser = Browser::default();
        assert_eq!(
            browser.sign_in(&world, "github"),
            oops("sign_up_not_permitted")
        );
        assert_eq!(world.find_user("new@example.com"), None);
        world.github_with(5, "octo@example.com", true);
        assert_eq!(browser.sign_in(&world, "github"), WELCOME);
    }
}

/// Hooks that refuse a sign-up, or that refuse a sign-in. They keep what they see.
#[derive(Clone, Default)]
struct TestHooks {
    refuse_user: bool,
    refuse_sign_in: bool,
    users: Arc<Mutex<Vec<UserCreating>>>,
    sign_ins: Arc<Mutex<Vec<SignInCompleting>>>,
}

impl Hooks for TestHooks {
    fn user_creating<'a>(
        &'a self,
        user: &'a UserCreating,
    ) -> BoxFuture<'a, Result<HookDecision<UserCreatingChanges>, HookError>> {
        self.users.lock().unwrap().push(user.clone());
        let refused = AuthError::new(ErrorCode::PermissionDenied);
        let changes = UserCreatingChanges {
            name: Some("Hook".into()),
        };
        let decision = if self.refuse_user {
            HookDecision::Refuse(refused)
        } else {
            HookDecision::Continue(changes)
        };
        Box::pin(async move { Ok(decision) })
    }

    fn sign_in_completing<'a>(
        &'a self,
        sign_in: &'a SignInCompleting,
    ) -> BoxFuture<'a, Result<HookDecision, HookError>> {
        self.sign_ins.lock().unwrap().push(sign_in.clone());
        let decision = if self.refuse_sign_in {
            HookDecision::Refuse(AuthError::new(ErrorCode::PermissionDenied))
        } else {
            HookDecision::Continue(())
        };
        Box::pin(async move { Ok(decision) })
    }
}

#[test]
fn arc_8_the_hooks_operate_for_a_provider_sign_in() {
    for (refuse_user, refuse_sign_in) in [(false, false), (true, false), (false, true)] {
        let hooks = TestHooks {
            refuse_user,
            refuse_sign_in,
            ..TestHooks::default()
        };
        let world = World::with(|_| {}, |builder, _| builder.hooks(hooks.clone()));
        world.github_with(5, "octo@example.com", true);
        let mut browser = Browser::default();
        let target = browser.sign_in(&world, "github");
        let users = hooks.users.lock().unwrap().clone();
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].email, Some(Email::new("octo@example.com")));
        assert!(users[0].email_verified);
        assert_eq!(users[0].source, SignUpSource::SignUp);
        let refused = refuse_user || refuse_sign_in;
        if refused {
            assert_eq!(target, oops("permission_denied"));
            assert_eq!(world.signed_in(&browser), None);
        } else {
            assert_eq!(target, WELCOME);
        }
        let user = world.find_user("octo@example.com");
        assert_eq!(user.is_none(), refuse_user);
        assert_eq!(user.and_then(|user| user.name).is_some(), !refuse_user);
        assert_eq!(
            hooks.sign_ins.lock().unwrap().len(),
            usize::from(!refuse_user)
        );
    }
}

/// Writes an active second factor of `user`.
fn second_factor(world: &World, user: UserId) {
    let store = &world.ports.store;
    let mut row = StoredTotp {
        user_id: user,
        enrollment: EnrollmentId::new(world.now(), [1; 10]).unwrap(),
        secret: seal::seal(
            &fixtures::keyring(),
            SealPurpose::TotpSeed,
            user.to_string().as_bytes(),
            &[7; 20],
            &pqauth_testkit::FakeEntropy::with_seed(5),
        )
        .unwrap(),
        algorithm: TotpAlgorithm::Sha256,
        status: TotpStatus::Pending,
        last_step: None,
        created_at: world.now(),
        confirmed_at: None,
    };
    assert!(run(store.write_pending_totp(&row)).unwrap());
    row.status = TotpStatus::Active;
    let earlier = pqauth_types::Timestamp::from_unix_micros(0).unwrap();
    assert!(run(store.activate_totp(&row, 1, world.now(), earlier, &[])).unwrap());
}

#[test]
fn tfa_1_a_provider_sign_in_with_a_second_factor_goes_to_the_challenge_page() {
    let world = World::with(
        |_| {},
        |builder, ports| {
            let config = pqauth_two_factor::TwoFactorConfig::default();
            builder.feature(pqauth_two_factor::TwoFactor::new(
                config,
                ports.store.clone(),
            ))
        },
    );
    world.github_with(5, "octo@example.com", true);
    Browser::default().sign_in(&world, "github");
    let user = world.find_user("octo@example.com").unwrap().id;
    second_factor(&world, user);
    let mut browser = Browser::default();
    let target = browser.sign_in(&world, "github");
    let id = target
        .strip_prefix("https://app.example/sign-in/challenge?challenge=")
        .and_then(|rest| rest.strip_suffix("&methods=totp,recovery_code"))
        .unwrap();
    let challenge = world.ports.store.challenge(id.parse().unwrap()).unwrap();
    assert_eq!(challenge.user_id, Some(user));
    assert_eq!(world.signed_in(&browser), None);
    assert!(browser.cookie("__Host-pqauth.challenge").is_some());
    assert_eq!(browser.cookie(FLOW), None);
}

#[test]
fn tfa_8_a_provider_sign_in_without_a_necessary_second_factor_goes_to_the_enrollment() {
    let world = World::with(
        |_| {},
        |builder, ports| {
            let mut config = pqauth_two_factor::TwoFactorConfig::default();
            config.required_for_all = true;
            builder.feature(pqauth_two_factor::TwoFactor::new(
                config,
                ports.store.clone(),
            ))
        },
    );
    world.github_with(5, "octo@example.com", true);
    let mut browser = Browser::default();
    let target = browser.sign_in(&world, "github");
    let id = target
        .strip_prefix("https://app.example/sign-in/challenge?challenge=")
        .and_then(|rest| rest.strip_suffix("&methods=totp_enrollment"))
        .unwrap();
    let challenge = world.ports.store.challenge(id.parse().unwrap()).unwrap();
    let user = world.find_user("octo@example.com").unwrap().id;
    assert_eq!(challenge.user_id, Some(user));
    assert_eq!(world.signed_in(&browser), None);
    assert!(browser.cookie("__Host-pqauth.challenge").is_some());
}

#[test]
fn oac_5_a_link_flow_links_the_provider_to_the_user_who_started_it() {
    let world = World::new();
    let user = world.user(1, true);
    let other = world.user(2, true);
    // The address of the provider has no effect on an explicit link.
    world.github_with(5, "user2@example.com", false);
    let mut browser = world.session_browser(user, 1);
    let session = browser.cookie("__Host-pqauth.session").unwrap().to_owned();
    let sent = browser.start_link(&world, "github");
    let response = browser.come_back(&world, "github", sent.get("state"));
    assert_eq!(location(&response), WELCOME);
    assert_eq!(world.identities(user).len(), 1);
    assert_eq!(world.identities(other), []);
    // The flow gives no new session.
    assert_eq!(
        browser.cookie("__Host-pqauth.session"),
        Some(session.as_str())
    );
    assert_eq!(world.ports.store.session_count(user), 1);
    let events = world.event_list();
    let linked: Vec<_> = events
        .iter()
        .filter(|event| event.kind == EventKind::IdentityLinked)
        .collect();
    assert_eq!(linked.len(), 1);
    assert_eq!(linked[0].actor, Actor::User(user));
    assert_eq!(linked[0].subject, Some(user.into()));
    // A second link of the same person writes the same row again.
    world.github_with(5, "new@example.com", true);
    let sent = browser.start_link(&world, "github");
    let response = browser.come_back(&world, "github", sent.get("state"));
    assert_eq!(location(&response), WELCOME);
    let rows = world.identities(user);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].email, Some(Email::new("new@example.com")));
}

#[test]
fn oac_5_a_different_session_at_the_callback_does_not_change_the_user_of_the_link() {
    let world = World::new();
    world.github_with(5, "octo@example.com", true);
    let (user, other) = (world.user(1, true), world.user(2, true));
    let mut browser = world.session_browser(user, 1);
    let sent = browser.start_link(&world, "github");
    // The session of the browser changes during the flow.
    let swapped = world.session_browser(other, 2);
    browser.cookies.extend(swapped.cookies);
    let response = browser.come_back(&world, "github", sent.get("state"));
    assert_eq!(location(&response), WELCOME);
    assert_eq!(world.identities(user).len(), 1);
    assert_eq!(world.identities(other), []);
}

#[test]
fn oac_5_a_link_flow_stops_when_its_session_does_not_exist() {
    use pqauth_core::session::SessionStore as _;
    let world = World::new();
    world.github_with(5, "octo@example.com", true);
    let user = world.user(1, true);
    // The session is revoked before the callback. Its flow goes away with it.
    let mut browser = world.session_browser(user, 1);
    let sent = browser.start_link(&world, "github");
    let revoke = move |store: &pqauth_testkit::MemoryStore, session| {
        assert!(run(store.delete_session(user, session)).unwrap());
    };
    revoke(&world.ports.store, world::session_id(world.now(), 1));
    let response = browser.come_back(&world, "github", sent.get("state"));
    assert_eq!(location(&response), error_page("invalid_token"));
    assert_eq!(world.idp.take_requests().len(), 0);
    // The session is revoked during the request to the provider, or before the write.
    for (n, method) in [(2, ""), (3, "link_identity")] {
        let mut browser = world.session_browser(user, n);
        let sent = browser.start_link(&world, "github");
        let session = world::session_id(world.now(), n);
        if method.is_empty() {
            let store = world.ports.store.clone();
            world
                .idp
                .during(GITHUB_USER, move || revoke(&store, session));
        } else {
            world
                .double
                .before(method, move |store| revoke(store, session));
        }
        let response = browser.come_back(&world, "github", sent.get("state"));
        assert_eq!(location(&response), oops("unauthenticated"));
    }
    assert_eq!(world.identities(user), []);
}

#[test]
fn oac_5_an_identity_of_a_different_user_does_not_move() {
    let world = World::new();
    let user = world.user(1, true);
    world.github_with(5, "octo@example.com", true);
    Browser::default().sign_in(&world, "github");
    let owner = world.find_user("octo@example.com").unwrap().id;
    let mut browser = world.session_browser(user, 1);
    let sent = browser.start_link(&world, "github");
    let response = browser.come_back(&world, "github", sent.get("state"));
    assert_eq!(location(&response), oops("already_exists"));
    assert_eq!(world.identities(user), []);
    assert_eq!(world.identities(owner).len(), 1);
    // A different callback takes the identity at the same time.
    world.github_with(6, "other@example.com", true);
    other_callback(&world, "link_identity", 9, None, "6");
    let sent = browser.start_link(&world, "github");
    let response = browser.come_back(&world, "github", sent.get("state"));
    assert_eq!(location(&response), oops("already_exists"));
    assert_eq!(world.identities(user), []);
}

#[test]
fn oac_8_a_link_also_needs_an_address_unless_the_configuration_permits_it() {
    for (require, target) in [(true, oops("email_required")), (false, WELCOME.into())] {
        let world = World::configured(|config| provider(config, "github").require_email = require);
        let user = world.user(1, true);
        let mut browser = world.session_browser(user, 1);
        let sent = browser.start_link(&world, "github");
        let response = browser.come_back(&world, "github", sent.get("state"));
        assert_eq!(location(&response), target);
        assert_eq!(world.identities(user).len(), usize::from(!require));
    }
}

const ACCESS: &str = "access_token_sealed";
const REFRESH: &str = "refresh_token_sealed";
const VERIFIER: &str = "verifier_sealed";

/// Opens `sealed` as the value of the column `column` in the row `row` (CRY-6).
fn open_at(
    sealed: &seal::Sealed,
    row: impl core::fmt::Display,
    column: &str,
) -> Result<pqauth_types::Secret<Vec<u8>>, impl core::fmt::Debug> {
    let place = format!("{row}/{column}");
    let purpose = SealPurpose::OAuthTokens;
    seal::open(&fixtures::keyring(), purpose, place.as_bytes(), sealed)
}

#[test]
fn cry_6_a_verifier_opens_only_as_a_verifier() {
    let world = World::new();
    world.github_with(5, "octo@example.com", true);
    let mut browser = Browser::default();
    let sent = browser.start(&world, "github");
    let state = SecretToken::parse(TokenKind::OneTime, sent.get("state")).unwrap();
    let found = run(world.ports.store.find_flow(&token::digest(&state)));
    let (challenge, flow) = found.unwrap().unwrap();
    let verifier = open_at(&flow.verifier, challenge.id, VERIFIER).unwrap();
    let text = core::str::from_utf8(verifier.expose_secret()).unwrap();
    assert_eq!(
        base64url::encode(&pkce_s256(text)),
        sent.get("code_challenge")
    );
    for column in [ACCESS, REFRESH] {
        assert!(open_at(&flow.verifier, challenge.id, column).is_err());
    }
}

#[test]
fn oac_6_the_tokens_are_sealed_with_the_identity_as_the_associated_data() {
    let world = World::new();
    world.github_with(5, "octo@example.com", true);
    let token = json!({ "access_token": "access-1", "refresh_token": "refresh-1", "token_type": "bearer", "expires_in": 3600, "scope": "user:email" });
    world.idp.always(GITHUB_TOKEN, &token);
    Browser::default().sign_in(&world, "github");
    let row = world.identity("github", "5").unwrap();
    let tokens = row.tokens.unwrap();
    for (sealed, column, other, text) in [
        (&tokens.access, ACCESS, REFRESH, "access-1"),
        (
            tokens.refresh.as_ref().unwrap(),
            REFRESH,
            ACCESS,
            "refresh-1",
        ),
    ] {
        let opened = open_at(sealed, row.id, column).unwrap();
        assert_eq!(opened.expose_secret(), text.as_bytes());
        // CRY-6: the blob does not open in a different row or in a different column.
        assert!(open_at(sealed, row.user_id, column).is_err());
        assert!(open_at(sealed, row.id, other).is_err());
        assert!(open_at(sealed, row.id, VERIFIER).is_err());
    }
    let life = tokens.access_expires_at.unwrap().unix_micros() - world.now().unix_micros();
    assert_eq!(life, 3_600_000_000);
    let listed = run(world.ports.store.list_identities(row.user_id)).unwrap();
    assert_eq!(listed[0].1, ["user:email"]);
}

#[test]
fn oac_6_with_no_scope_in_the_answer_the_granted_scopes_are_the_scopes_of_the_request() {
    let world = World::configured(|config| {
        let github = provider(config, "github");
        github.scopes = vec!["read:org".into()];
        github.optional_scopes = vec!["repo".into(), "gist".into()];
    });
    world.github_with(5, "octo@example.com", true);
    let granted = |scopes: &Value, scope: Option<&str>| {
        let mut token = json!({ "access_token": "a", "token_type": "bearer" });
        if let Some(scope) = scope {
            token["scope"] = json!(scope);
        }
        world.idp.always(GITHUB_TOKEN, &token);
        let mut browser = Browser::default();
        let body = json!({ "redirect_to": "/", "error_redirect_to": "/", "scopes": scopes });
        let path = "/v1/sign-in/oauth/github";
        let response = browser.call(&world, Method::POST, path, &body.to_string());
        let sent = world::sent(&response);
        browser.come_back(&world, "github", sent.get("state"));
        let user = world.signed_in(&browser).unwrap();
        run(world.ports.store.list_identities(user)).unwrap()[0]
            .1
            .clone()
    };
    let base = ["read:org", "read:user", "user:email"];
    assert_eq!(granted(&json!([]), None), base);
    // The client asked for an optional scope.
    let more = ["gist", "read:org", "read:user", "user:email"];
    assert_eq!(granted(&json!(["gist"]), None), more);
    // The list of the provider is the correct list when there is one.
    assert_eq!(granted(&json!(["repo"]), Some("repo")), ["repo"]);
}

#[test]
fn oac_6_the_storage_of_the_tokens_can_be_off_for_one_provider() {
    let world = World::configured(|config| provider(config, "github").store_tokens = false);
    world.github_with(5, "octo@example.com", true);
    assert_eq!(Browser::default().sign_in(&world, "github"), WELCOME);
    let row = world.identity("github", "5").unwrap();
    assert_eq!(row.tokens, None);
    // The stored tokens of an earlier configuration go away at the next sign-in.
    let ports = TestPorts::new();
    let on = World::on_ports(ports.clone(), |_| {}, |builder, _| builder);
    on.github_with(5, "octo@example.com", true);
    Browser::default().sign_in(&on, "github");
    assert!(on.identity("github", "5").unwrap().tokens.is_some());
    let off = World::on_ports(
        ports,
        |config| provider(config, "github").store_tokens = false,
        |builder, _| builder,
    );
    off.github_with(5, "octo@example.com", true);
    Browser::default().sign_in(&off, "github");
    assert_eq!(off.identity("github", "5").unwrap().tokens, None);
}

#[test]
fn api_5_the_callback_validates_the_target_again() {
    let ports = TestPorts::new();
    let earlier = World::on_ports(
        ports.clone(),
        |config| {
            config.redirect_origins =
                TrustedOrigins::new([Origin::parse("https://old.example").unwrap()]);
        },
        |builder, _| builder,
    );
    let mut browser = Browser::default();
    let body = json!({ "redirect_to": "https://old.example/a", "error_redirect_to": "https://old.example/b" });
    let path = "/v1/sign-in/oauth/github";
    let response = browser.call(&earlier, Method::POST, path, &body.to_string());
    let sent = world::sent(&response);
    // The application removed the origin after the start.
    let world = World::on_ports(ports, |_| {}, |builder, _| builder);
    let response = browser.come_back(&world, "github", sent.get("state"));
    assert_eq!(location(&response), error_page("validation_failed"));
    assert_eq!(world.idp.take_requests().len(), 0);
}

#[test]
fn oac_1_api_5_a_form_provider_answers_with_a_form_from_its_own_origin() {
    const PATH: &str = "/v1/oauth/callback/forms";
    let world = World::new();
    world.generic_with("forms", "sub-1", "f@example.com", &json!(true));
    let mut browser = Browser::default();
    let sent = browser.start(&world, "forms");
    assert!(browser.cookie(FLOW_POST).is_some());
    let form = format!("code=c&state={}", sent.get("state"));
    let response = browser.post_form(&world, PATH, "https://evil.example", &form);
    assert_eq!(response.status().as_u16(), 403);
    let other = "/v1/oauth/callback/github";
    let response = browser.post_form(&world, other, "https://forms.example", &form);
    assert_eq!(response.status().as_u16(), 403);
    // The redirect callback does not accept this provider.
    let response = browser.navigate(&world, &format!("{PATH}?{form}"));
    assert_eq!(location(&response), error_page("not_found"));
    let response = browser.post_form(&world, PATH, "https://forms.example", &form);
    assert_eq!(location(&response), WELCOME);
    assert!(world.signed_in(&browser).is_some());
    assert_eq!(browser.cookie(FLOW_POST), None);
}

#[test]
fn oac_5_the_verified_state_of_a_provider_is_only_the_json_value_true() {
    for (verified, accepted) in [
        (json!(true), true),
        (json!("true"), false),
        (json!(1), false),
        (Value::Null, false),
    ] {
        let world = World::configured(|config| provider(config, "forms").trusted = true);
        world.user(1, true);
        world.generic_with("forms", "sub-1", "user1@example.com", &verified);
        let mut browser = Browser::default();
        let sent = browser.start(&world, "forms");
        let form = format!("code=c&state={}", sent.get("state"));
        let path = "/v1/oauth/callback/forms";
        let response = browser.post_form(&world, path, "https://forms.example", &form);
        let expected = if accepted {
            WELCOME.into()
        } else {
            oops("email_not_verified")
        };
        assert_eq!(location(&response), expected, "{verified}");
    }
}

#[test]
fn api_4_the_callback_gives_no_session_to_a_bearer_client() {
    let world = World::new();
    let mut browser = Browser::default();
    let sent = browser.start(&world, "github");
    let path = format!(
        "/v1/oauth/callback/github?code=c&state={}",
        sent.get("state")
    );
    let mut request = browser.request(Method::GET, &path, "");
    request.headers_mut().remove("origin");
    request.headers_mut().remove("sec-fetch-site");
    request
        .headers_mut()
        .insert(AUTHORIZATION, "Bearer pqs_x".parse().unwrap());
    let response = world.send(request);
    assert_eq!(response.headers().get(SET_COOKIE), None);
    if let Some(target) = response.headers().get(LOCATION) {
        assert!(target.to_str().unwrap().contains("error="));
    } else {
        assert!(response.status().is_client_error());
    }
    assert_eq!(world.idp.take_requests().len(), 0);
}

#[test]
fn pol_8_no_event_has_a_secret_of_the_flow() {
    let world = World::new();
    world.github_with(5, "octo@example.com", true);
    let mut browser = Browser::default();
    let sent = browser.start(&world, "github");
    let cookie = browser.cookie(FLOW).unwrap().to_owned();
    browser.come_back(&world, "github", sent.get("state"));
    let text = format!("{:?}", world.event_list());
    assert!(text.contains("SignIn"), "{text}");
    for secret in [
        sent.get("state"),
        &cookie,
        "the-code",
        "gho_access",
        "github-secret",
    ] {
        assert!(!text.contains(secret), "{text}");
    }
}
