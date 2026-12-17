//! The logout that a relying party starts: `/oauth2/end-session` and the routes of the logout
//! page (OAP-14).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;

use http::header::{CONTENT_TYPE, ORIGIN, SET_COOKIE};
use http::{Method, Request, Response};
use pqauth_core::ConfigProblem;
use pqauth_core::challenge::Challenge;
use pqauth_core::feature::FeatureId;
use pqauth_core::session::SessionStore as _;
use pqauth_http::Buffered;
use pqauth_oauth_provider::store::{LogoutRequest, OAuthProviderStore as _};
use pqauth_oauth_provider::{OAuthProviderConfig, OAuthProviderFeature};
use pqauth_testkit::{TestPorts, fixtures, now_or_never};
use pqauth_tokens::{Audience, AuthTokens as _, SignToken as _, TokensConfig, TokensFeature};
use pqauth_types::{ChallengeId, OAuthClientId, SessionId, UserId};
use serde_json::{Map, Value, json};
use world::flow::{API, Client, LIFE, Params, Redirect, Visitor};
use world::tokens::*;
use world::{Answer, DENIED, NOT_FOUND, World, confidential, public, with};

const END: &str = "/oauth2/end-session";
const REQUESTS: &str = "/v1/oauth/logout-requests";
/// The URL of the logout page.
const PAGE: &str = "https://app.example/logout";
/// The post-logout URI of the client. It has its own query.
const BYE: &str = "https://app.example.com/bye?tenant=1&x=%2F";
const OTHER_BYE: &str = "https://app.example.com/out";
const MALFORMED: (u16, &str) = (400, "malformed_request");

fn new_client(world: &World) -> Client {
    world.client_with(|body| with(body, "post_logout_redirect_uris", json!([BYE, OTHER_BYE])))
}

/// Creates one more client, and gives its identifier.
fn second_client(world: &World, client: &Client) -> String {
    let (_, created) = client.admin.client(world, &confidential());
    created["client"]["client_id"].as_str().unwrap().to_owned()
}

/// Sends the request with `GET`, from a link of a different site.
fn end_query(world: &World, visitor: &Visitor, query: &str) -> Redirect {
    let request = Request::builder()
        .uri(format!("{END}?{query}"))
        .header("sec-fetch-site", "cross-site");
    visitor.redirect(&visitor.send(world, request.body(Buffered::empty()).unwrap()))
}

fn end(world: &World, visitor: &Visitor, params: &Params) -> Redirect {
    end_query(world, visitor, &params.encode())
}

/// Sends the request with a form of the site of the client.
fn end_form(world: &World, visitor: &Visitor, params: &Params) -> Redirect {
    let request = Request::builder()
        .method(Method::POST)
        .uri(END)
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(ORIGIN, "https://app.example.com")
        .header("sec-fetch-site", "cross-site");
    let body = Buffered::from(params.encode().into_bytes());
    visitor.redirect(&visitor.send(world, request.body(body).unwrap()))
}

/// Gives the identifier of the request. The redirect must go to the page with no error.
fn id_of(answer: &Redirect) -> String {
    assert_eq!((answer.status, answer.target()), (303, PAGE), "{answer:?}");
    let query = answer.query();
    assert_eq!(query.len(), 1, "{answer:?}");
    query["request_id"].clone()
}

fn start(world: &World, visitor: &Visitor, params: &Params) -> String {
    id_of(&end(world, visitor, params))
}

/// The redirect must go to the logout page with exactly this error, and it must set no cookie.
fn assert_error(answer: &Redirect, error: &str, name: &str) {
    let expected = format!("{PAGE}?error={error}");
    assert_eq!(
        (answer.status, answer.location.as_str()),
        (303, expected.as_str()),
        "{name}"
    );
    assert_eq!(answer.cookies, [""; 0], "{name}");
}

fn stored(world: &World, id: &str) -> (Challenge, LogoutRequest) {
    let id: ChallengeId = id.parse().unwrap();
    let found = now_or_never(world.ports.store.find_logout_request(id));
    found.unwrap().unwrap().unwrap()
}

fn details(world: &World, visitor: &Visitor, id: &str) -> Answer {
    let path = format!("{REQUESTS}/{id}");
    visitor.call(world, &Method::GET, &path, &json!({}))
}

fn confirm_path(id: &str) -> String {
    format!("{REQUESTS}/{id}/confirm")
}

fn confirm(world: &World, visitor: &Visitor, id: &str) -> Answer {
    visitor.call(world, &Method::POST, &confirm_path(id), &json!({}))
}

/// Goes through a new authorization of the session of `visitor`, and gives the tokens.
fn tokens(world: &World, client: &Client, visitor: &Visitor, scope: &str) -> Tokens {
    let id = visitor.start(world, &request(client, scope));
    let code = visitor.decide(world, &id, true).code_of_redirect();
    world.token(client, &code_form(&code)).ok()
}

fn sessions(world: &World, user: UserId) -> Vec<SessionId> {
    let found = now_or_never(world.ports.store.list_sessions(user, world.at(0)));
    let found = found.unwrap().unwrap();
    found.iter().map(|(session, _)| session.id).collect()
}

/// A correct payload of an ID token of `client`, with no time.
fn claims(client: &str) -> Map<String, Value> {
    let claims = json!({"aud": client, "sub": fixtures::user_id(2)});
    claims.as_object().unwrap().clone()
}

fn sign(world: &World, typ: &'static str, claims: Map<String, Value>) -> String {
    let life = Duration::from_mins(10);
    let signed = now_or_never(world.auth.sign_token(typ, life, claims));
    signed.unwrap().unwrap().expose_secret().clone()
}

fn hint(token: &str) -> Params {
    form(&[("id_token_hint", token)])
}

#[test]
fn oap_14_a_correct_request_goes_to_the_page_with_its_identifier() {
    let world = World::new();
    let client = new_client(&world);
    let user = world.user(2, &[]);
    let browser = world.visitor(user);
    let token = tokens(&world, &client, &browser, SCOPES);
    let params = hint(token.id())
        .add("client_id", &client.id)
        .add("post_logout_redirect_uri", BYE)
        .add("state", "s 1&~")
        .add("ui_locales", "de")
        .add("ui_locales", "en");
    for post in [false, true] {
        let visitor = Visitor::new();
        let answer = if post {
            end_form(&world, &visitor, &params)
        } else {
            end(&world, &visitor, &params)
        };
        let (challenge, request) = stored(&world, &id_of(&answer));
        assert_eq!(challenge.created_at, world.at(0));
        assert_eq!(challenge.expires_at, world.at(30 * 60));
        assert!(challenge.user_id.is_none() && challenge.secret_digest.is_none());
        let id = request.client_id.map(|id| id.to_string());
        assert_eq!(id.as_ref(), Some(&client.id));
        assert!(request.has_hint);
        assert_eq!(request.session_id, Some(sessions(&world, user)[0]));
        assert_eq!(request.post_logout_redirect_uri.as_deref(), Some(BYE));
        assert_eq!(request.state.as_deref(), Some("s 1&~"));
        // The cookie is the cookie of OAP-7.
        let value = visitor.cookie.borrow().clone().unwrap();
        let header = format!(
            "__Host-pqauth_authorize={value}; Path=/; Max-Age=1800; Secure; HttpOnly; SameSite=Lax"
        );
        assert_eq!(answer.cookies, [header]);
    }
    // The endpoint ends no session.
    assert_eq!(sessions(&world, user).len(), 1);
}

#[test]
fn oap_14_each_parameter_is_optional_and_an_empty_one_is_the_same_as_none() {
    let world = World::new();
    let client = new_client(&world);
    let visitor = Visitor::new();
    let empty = [
        "id_token_hint",
        "client_id",
        "post_logout_redirect_uri",
        "state",
    ]
    .map(|name| (name, ""));
    for params in [form(&[]), form(&empty)] {
        for answer in [
            end(&world, &visitor, &params),
            end_form(&world, &visitor, &params),
        ] {
            let (_, request) = stored(&world, &id_of(&answer));
            assert!(!request.has_hint && request.session_id.is_none());
            assert!(request.client_id.is_none());
            assert!(request.post_logout_redirect_uri.is_none() && request.state.is_none());
        }
    }
    // The client comes from the hint, with no client_id.
    let token = sign(&world, "JWT", claims(&client.id));
    let params = hint(&token).add("post_logout_redirect_uri", OTHER_BYE);
    let (_, request) = stored(&world, &start(&world, &visitor, &params));
    assert_eq!(request.client_id.unwrap().to_string(), client.id);
    // A hint with no session, for example of a grant with offline_access (OAP-12).
    assert!(request.has_hint && request.session_id.is_none());
    let only_client = form(&[("client_id", &client.id)]);
    let (_, request) = stored(&world, &start(&world, &visitor, &only_client));
    assert_eq!(request.client_id.unwrap().to_string(), client.id);
}

#[test]
fn oap_14_an_invalid_request_stores_nothing_and_goes_to_no_uri_of_the_request() {
    let world = World::new();
    let client = new_client(&world);
    let other = second_client(&world, &client);
    let token = sign(&world, "JWT", claims(&client.id));
    let unknown = OAuthClientId::new(world.at(0), [9; 10])
        .unwrap()
        .to_string();
    let of_client = || form(&[("client_id", client.id.as_str())]);
    let long = "s".repeat(1_025);
    let mut cases = vec![
        ("no client", form(&[("post_logout_redirect_uri", BYE)])),
        (
            "a different client in the hint",
            hint(&token).add("client_id", &other),
        ),
        ("a malformed client", form(&[("client_id", "x")])),
        ("an unknown client", form(&[("client_id", &unknown)])),
        (
            "an unknown client in the hint",
            hint(&sign(&world, "JWT", claims(&unknown))),
        ),
        (
            "a URI of a different client",
            form(&[("client_id", &other), ("post_logout_redirect_uri", BYE)]),
        ),
        ("a long state", of_client().add("state", &long)),
        ("a state with a line", of_client().add("state", "a\nb")),
        (
            "a state that is not ASCII",
            of_client().add("state", "\u{e9}"),
        ),
    ];
    for uri in [
        "https://evil.example/bye",
        "https://app.example.com:8443/bye?tenant=1&x=%2F",
        "https://app.example.com/bye",
        "https://app.example.com/bye?tenant=1&x=%2F&y=1",
        "https://app.example.com/bye?tenant=1&x=/",
        "https://APP.example.com/bye?tenant=1&x=%2F",
        "https://app.example.com/out/",
        "https://app.example.com/out#x",
        "https://app.example.com/out\r\nset-cookie: a=b",
        "javascript:alert(1)",
        "/logout",
        // A redirect URI is not a post-logout URI.
        "https://app.example.com/callback",
    ] {
        cases.push((uri, of_client().add("post_logout_redirect_uri", uri)));
    }
    let writes = world.racing.writes();
    let visitor = Visitor::new();
    for (name, params) in &cases {
        // The answer has no state, because the page of the application gets no redirect.
        let params = if params.encode().contains("state=") {
            params.clone()
        } else {
            params.clone().add("state", "s")
        };
        assert_error(&end(&world, &visitor, &params), "invalid_request", name);
        let answer = end_form(&world, &visitor, &params);
        assert_error(&answer, "invalid_request", name);
    }
    assert_eq!(world.racing.writes(), writes);
}

#[test]
fn oap_14_the_port_of_a_loopback_uri_must_also_be_equal() {
    let world = World::new();
    let uris = json!(["http://127.0.0.1:3000/bye", "com.example.app:/bye"]);
    let client = world.client_with(|body| {
        let native = with(public(), "post_logout_redirect_uris", uris);
        with(native, "scopes", body["scopes"].clone())
    });
    let visitor = Visitor::new();
    let params = |uri| {
        form(&[
            ("client_id", client.id.as_str()),
            ("post_logout_redirect_uri", uri),
        ])
    };
    for uri in ["http://127.0.0.1:3000/bye", "com.example.app:/bye"] {
        let (_, request) = stored(&world, &start(&world, &visitor, &params(uri)));
        assert_eq!(request.post_logout_redirect_uri.as_deref(), Some(uri));
    }
    let other_port = params("http://127.0.0.1:3001/bye");
    let answer = end(&world, &visitor, &other_port);
    assert_error(&answer, "invalid_request", "a different port");
}

#[test]
fn oap_14_a_parameter_that_occurs_two_times_gives_an_error() {
    let world = World::new();
    let client = new_client(&world);
    let token = sign(&world, "JWT", claims(&client.id));
    let base = hint(&token)
        .add("client_id", &client.id)
        .add("post_logout_redirect_uri", BYE)
        .add("state", "s");
    let visitor = Visitor::new();
    for (name, value) in &base.0 {
        for second in [value, "", "x"] {
            let params = base.clone().add(name, second);
            assert_error(&end(&world, &visitor, &params), "invalid_request", name);
            let answer = end_form(&world, &visitor, &params);
            assert_error(&answer, "invalid_request", name);
        }
        let (first, rest) = name.split_at(1);
        let query = format!("%{:02x}{rest}=x&{}", first.as_bytes()[0], base.encode());
        let answer = end_query(&world, &visitor, &query);
        assert_error(&answer, "invalid_request", &query);
    }
    start(&world, &visitor, &base);
}

#[test]
fn oap_14_an_incorrect_hint_gives_an_error() {
    let mut tokens_config = TokensConfig::new([Audience::new(API)]);
    tokens_config.mount = String::from("/auth");
    let world = World::with(|parts| parts.tokens = tokens_config);
    let client = new_client(&world);
    let user = world.user(2, &[]);
    let browser = world.visitor(user);
    let token = tokens(&world, &client, &browser, SCOPES);
    let id = token.id();
    let (input, signature) = id.rsplit_once('.').unwrap();
    let (header, payload) = input.split_once('.').unwrap();
    let mut other_signature = signature.to_owned().into_bytes();
    other_signature[10] = if other_signature[10] == b'A' {
        b'B'
    } else {
        b'A'
    };
    let other_signature = String::from_utf8(other_signature).unwrap();
    let other_claims = claims(&second_client(&world, &client));
    let other = sign(&world, "JWT", other_claims.clone());
    let other_payload = other.split('.').nth(1).unwrap();
    let session_jwt = browser.call(
        &world,
        &Method::POST,
        "/v1/token",
        &json!({"audience": API}),
    );
    // The same keys with a different issuer.
    let second_issuer = World::on(world.ports.clone(), |parts| {
        parts.tokens.mount = String::from("/other");
    });
    // The same issuer with different keys.
    let second_keys = World::with(|parts| parts.seed = 2);
    let changed = |name: &str, value: Value| {
        let mut claims = claims(&client.id);
        claims.insert(name.to_owned(), value);
        sign(&world, "JWT", claims)
    };
    let mut no_subject = claims(&client.id);
    no_subject.remove("sub");
    let visitor = Visitor::new();
    for (name, hint_text) in [
        ("no token", String::from("x")),
        (
            "an incorrect signature",
            format!("{input}.{other_signature}"),
        ),
        ("no signature", format!("{input}.")),
        (
            "a different payload",
            format!("{header}.{other_payload}.{signature}"),
        ),
        ("a part that is missing", format!("{header}.{payload}")),
        (
            "a different issuer",
            sign(&second_issuer, "JWT", claims(&client.id)),
        ),
        (
            "an unknown key",
            sign(&second_keys, "JWT", claims(&client.id)),
        ),
        ("an access token", token.access().to_owned()),
        ("a refresh token", token.refresh().to_owned()),
        (
            "the type at+jwt",
            sign(&world, "at+jwt", claims(&client.id)),
        ),
        (
            "a session JWT",
            session_jwt.body["token"].as_str().unwrap().to_owned(),
        ),
        ("two audiences", changed("aud", json!([client.id, "x"]))),
        (
            "a session that is no identifier",
            changed("sid", json!("x")),
        ),
        ("no subject", sign(&world, "JWT", no_subject)),
        ("a long text", "a".repeat(17 * 1_024)),
    ] {
        let answer = end_form(&world, &visitor, &hint(&hint_text));
        assert_error(&answer, "invalid_request", name);
        assert!(!format!("{answer:?}").contains(&hint_text) || name == "no token");
    }
    start(&world, &visitor, &hint(id));
}

#[test]
fn oap_14_the_hint_can_be_an_expired_token_of_a_retired_key() {
    let world = World::new();
    let client = new_client(&world);
    let token = sign(&world, "JWT", claims(&client.id));
    let visitor = Visitor::new();
    let accepted = || {
        let (_, request) = stored(&world, &start(&world, &visitor, &hint(&token)));
        request.has_hint
    };
    world.advance(86_400);
    let expired = world.verify(&token, "JWT", &client.id);
    assert_eq!(expired, Err(pqauth_tokens::jose::JoseError::Expired));
    assert!(accepted());
    let maintain = || now_or_never(world.auth.maintenance()).unwrap().unwrap();
    now_or_never(world.auth.tokens().rotate_key())
        .unwrap()
        .unwrap();
    world.advance(300);
    maintain();
    world.advance(7_200);
    maintain();
    let retired = world.verify(&token, "JWT", &client.id);
    assert_eq!(retired, Err(pqauth_tokens::jose::JoseError::UnknownKid));
    assert!(accepted());
}

#[test]
fn oap_14_a_failure_of_the_server_goes_to_the_page() {
    let world = World::new();
    let client = new_client(&world);
    let visitor = Visitor::new();
    let params = form(&[("client_id", client.id.as_str())]);
    world.racing.fail_writes();
    let answer = end(&world, &visitor, &params);
    assert_error(&answer, "server_error", "the write fails");
    world.racing.fail_reads();
    let answer = end(&world, &visitor, &params);
    assert_error(&answer, "server_error", "the client is not known");
}

#[test]
fn oap_14_the_configuration_has_the_path_of_the_logout_page() {
    let world = World::with(|parts| {
        parts.config = OAuthProviderConfig::new("/authorize").logout_page("/app/bye");
    });
    let answer = end(&world, &Visitor::new(), &form(&[]));
    assert_eq!(answer.target(), "https://app.example/app/bye");

    let problems = |page: &str| {
        let ports = TestPorts::new();
        let store = ports.store.clone();
        let config = OAuthProviderConfig::new("/authorize").logout_page(page);
        let built = pqauth_testkit::builder(&ports)
            .unwrap()
            .feature(OAuthProviderFeature::new(config, store.clone()))
            .feature(TokensFeature::new(TokensConfig::new([]), store))
            .build();
        built.map_or_else(|error| error.problems().to_vec(), |_| Vec::new())
    };
    assert_eq!(problems("/logout.html"), []);
    let expected = ConfigProblem::SettingOutOfRange {
        feature: FeatureId::OAuthProvider,
        setting: "logout_page",
    };
    for page in ["", "logout", "//evil.example/logout", "/logout?x=1"] {
        assert_eq!(problems(page), core::slice::from_ref(&expected), "{page}");
    }
}

#[test]
fn oap_14_the_details_show_the_client_the_host_and_the_effect() {
    let world = World::new();
    let client = new_client(&world);
    let user = world.user(2, &[]);
    let visitor = world.visitor(user);
    let token = tokens(&world, &client, &visitor, SCOPES);
    let full = hint(token.id()).add("post_logout_redirect_uri", BYE);
    let id = start(&world, &visitor, &full);
    let expected = json!({
        "client_name": "Web",
        "redirect_host": "app.example.com",
        "ends_session": true,
    });
    let answer = details(&world, &visitor, &id);
    assert_eq!((answer.status, answer.body), (200, expected));
    let id = start(&world, &visitor, &form(&[]));
    let answer = details(&world, &visitor, &id);
    assert_eq!(
        (answer.status, answer.body),
        (200, json!({"ends_session": true}))
    );
    // The session of the browser is a different one, or there is none.
    let id = start(&world, &visitor, &full);
    for next in [Some(user), None] {
        match next {
            Some(user) => visitor.sign_in(&world, user),
            None => *visitor.session.borrow_mut() = None,
        }
        let answer = details(&world, &visitor, &id);
        assert_eq!(answer.body["ends_session"], false, "{next:?}");
    }
    // A read changes nothing.
    assert_eq!(sessions(&world, user).len(), 2);
    assert!(stored(&world, &id).0.consumed_at.is_none());
}

#[test]
fn oap_14_the_confirmation_ends_the_session_that_the_hint_names() {
    let world = World::new();
    let client = new_client(&world);
    let user = world.user(2, &[]);
    let visitor = world.visitor(user);
    let token = tokens(&world, &client, &visitor, SCOPES);
    let params = hint(token.id())
        .add("post_logout_redirect_uri", BYE)
        .add("state", "a b");
    let id = start(&world, &visitor, &params);
    let answer = confirm(&world, &visitor, &id);
    let url = "https://app.example.com/bye?tenant=1&x=%2F&state=a+b";
    let expected = json!({"session_ended": true, "redirect_to": url});
    assert_eq!((answer.status, answer.body), (200, expected));
    assert_eq!(sessions(&world, user), []);
    // The request is gone for each later call.
    for answer in [
        details(&world, &visitor, &id),
        confirm(&world, &visitor, &id),
    ] {
        assert_eq!(answer.code(), NOT_FOUND);
    }
}

#[test]
fn oap_14_the_confirmation_with_no_hint_ends_the_session_of_the_browser() {
    let world = World::new();
    let client = new_client(&world);
    let user = world.user(2, &[]);
    let other = world.visitor(user);
    let of_client = form(&[("client_id", client.id.as_str())]);
    for params in [form(&[]), of_client] {
        let visitor = world.visitor(user);
        let id = start(&world, &visitor, &params);
        let answer = confirm(&world, &visitor, &id);
        // With no post-logout URI, the answer has no URL.
        assert_eq!(
            (answer.status, answer.body),
            (200, json!({"session_ended": true}))
        );
        // The other session of the user stays.
        assert_eq!(sessions(&world, user).len(), 1);
    }
    assert_eq!(
        confirm(&world, &other, &start(&world, &other, &form(&[]))).status,
        200
    );
    assert_eq!(sessions(&world, user), []);
}

#[test]
fn oap_14_a_hint_for_a_different_session_ends_no_session() {
    let world = World::new();
    let client = new_client(&world);
    let (user, other_user) = (world.user(2, &[]), world.user(3, &[]));
    let own = world.visitor(user);
    let other_session = world.visitor(user);
    let other_person = world.visitor(other_user);
    let token = |visitor| {
        let tokens = tokens(&world, &client, visitor, SCOPES);
        tokens.id().to_owned()
    };
    for (name, hint_text) in [
        ("a different session", token(&other_session)),
        ("a different user", token(&other_person)),
        ("no session", sign(&world, "JWT", claims(&client.id))),
    ] {
        let params = hint(&hint_text).add("post_logout_redirect_uri", OTHER_BYE);
        let id = start(&world, &own, &params);
        assert_eq!(details(&world, &own, &id).body["ends_session"], false);
        let answer = confirm(&world, &own, &id);
        let expected = json!({"session_ended": false, "redirect_to": OTHER_BYE});
        assert_eq!((answer.status, answer.body), (200, expected), "{name}");
        assert_eq!(confirm(&world, &own, &id).code(), NOT_FOUND, "{name}");
    }
    assert_eq!(sessions(&world, user).len(), 2);
    assert_eq!(sessions(&world, other_user).len(), 1);
}

#[test]
fn oap_14_a_user_with_no_session_comes_back_to_the_client() {
    let world = World::new();
    let client = new_client(&world);
    let user = world.user(2, &[]);
    let visitor = world.visitor(user);
    let token = tokens(&world, &client, &visitor, SCOPES);
    let params = hint(token.id()).add("post_logout_redirect_uri", OTHER_BYE);
    let before = start(&world, &visitor, &params);
    now_or_never(world.ports.store.delete_sessions(user, None))
        .unwrap()
        .unwrap();
    // The session ended after the request, and before the request.
    let after = start(&world, &visitor, &params);
    // A new session is not the session of the hint.
    let expected = json!({"session_ended": false, "redirect_to": OTHER_BYE});
    let answer = confirm(&world, &visitor, &before);
    assert_eq!((answer.status, &answer.body), (200, &expected));
    visitor.sign_in(&world, user);
    let answer = confirm(&world, &visitor, &after);
    assert_eq!((answer.status, &answer.body), (200, &expected));
    assert_eq!(sessions(&world, user).len(), 1);
}

#[test]
fn oap_14_the_state_comes_back_without_a_change_and_the_uri_keeps_its_query() {
    let world = World::new();
    let uris = json!([
        BYE,
        OTHER_BYE,
        "https://app.example.com/q?",
        "com.example.app:/bye",
    ]);
    let client = world.client_with(|body| {
        let native = with(public(), "post_logout_redirect_uris", uris);
        with(native, "scopes", body["scopes"].clone())
    });
    let visitor = Visitor::new();
    let back = |uri: &str, state: Option<&str>| {
        let mut params = form(&[
            ("client_id", client.id.as_str()),
            ("post_logout_redirect_uri", uri),
        ]);
        if let Some(state) = state {
            params = params.add("state", state);
        }
        let answer = confirm(&world, &visitor, &start(&world, &visitor, &params));
        assert_eq!(answer.status, 200, "{answer:?}");
        answer.body["redirect_to"].as_str().unwrap().to_owned()
    };
    let all: String = (b' '..=b'~').map(char::from).collect();
    let longest = "s".repeat(1_024);
    for state in [all.as_str(), longest.as_str(), "a=b&code=x&iss=y#z", "%25+"] {
        let url = back(BYE, Some(state));
        assert!(url.starts_with(&format!("{BYE}&state=")), "{url}");
        let query = world::flow::query(&url);
        assert_eq!(query.len(), 3, "{url}");
        assert_eq!(query["state"], state);
        assert!(!url.contains('#'), "{url}");
    }
    for (uri, expected) in [
        (OTHER_BYE, "https://app.example.com/out?state=1"),
        (
            "https://app.example.com/q?",
            "https://app.example.com/q?state=1",
        ),
        ("com.example.app:/bye", "com.example.app:/bye?state=1"),
    ] {
        assert_eq!(back(uri, Some("1")), expected);
        assert_eq!(back(uri, None), uri);
        assert_eq!(back(uri, Some("")), uri);
    }
}

#[test]
fn oap_14_a_different_browser_gets_not_found() {
    let world = World::new();
    let user = world.user(2, &[]);
    let visitor = world.visitor(user);
    let id = start(&world, &visitor, &form(&[]));
    let refused = |visitor: &Visitor, id: &str, expected: (u16, &str), name: &str| {
        let mut unknown = details(&world, visitor, id);
        assert_eq!(unknown.code(), expected, "{name}");
        assert_eq!(confirm(&world, visitor, id).code(), expected, "{name}");
        unknown.body.as_object_mut().unwrap().remove("request_id");
        unknown.body
    };
    let other = world.visitor(user);
    let no_cookie = refused(&other, &id, NOT_FOUND, "no cookie");
    start(&world, &other, &form(&[]));
    let cookie = refused(&other, &id, NOT_FOUND, "a different cookie");
    let unknown = ChallengeId::new(world.at(0), [9; 10]).unwrap().to_string();
    let unknown = refused(&visitor, &unknown, NOT_FOUND, "no such request");
    for body in [&no_cookie, &cookie] {
        assert_eq!(body, &unknown);
    }
    refused(&visitor, "x", MALFORMED, "not an identifier");
    // A request of the authorization endpoint is not a logout request.
    let client = new_client(&world);
    let request = visitor.start(&world, &Params::new(&client));
    refused(&visitor, &request, NOT_FOUND, "an authorization request");
    assert_eq!(visitor.details(&world, &id).code(), NOT_FOUND);
    assert_eq!(sessions(&world, user).len(), 2);
    assert_eq!(confirm(&world, &visitor, &id).body["session_ended"], true);
}

#[test]
fn oap_14_a_request_stops_after_thirty_minutes() {
    let world = World::new();
    let user = world.user(2, &[]);
    let visitor = world.visitor(user);
    let first = start(&world, &visitor, &form(&[]));
    let second = start(&world, &visitor, &form(&[]));
    world.advance(LIFE.as_secs() - 1);
    // The first confirmation has no session. Thus the second one shows that a session stays.
    let session = visitor.session.take();
    assert_eq!(confirm(&world, &visitor, &first).status, 200);
    *visitor.session.borrow_mut() = session;
    world.advance(1);
    assert_eq!(details(&world, &visitor, &second).code(), NOT_FOUND);
    assert_eq!(confirm(&world, &visitor, &second).code(), NOT_FOUND);
    assert_eq!(sessions(&world, user).len(), 1);
}

#[test]
fn arc_6_oap_14_two_confirmations_at_the_same_time_end_one_session() {
    let world = World::new();
    let user = world.user(2, &[]);
    let visitor = world.visitor(user);
    let id = start(&world, &visitor, &form(&[]));
    let session = sessions(&world, user)[0];
    let (key, at) = (id.parse().unwrap(), world.at(0));
    // The other confirmation writes after the read of this one.
    world.racing.before_write(move |store| {
        let confirmed = store.confirm_logout_request(key, Some((user, session)), at);
        now_or_never(confirmed).unwrap().unwrap();
    });
    let answer = confirm(&world, &visitor, &id);
    assert_eq!(answer.code(), NOT_FOUND);
    assert_eq!(sessions(&world, user), []);
    assert_eq!(revocations(&world).len(), 0);
}

/// Gives the events of a session that ended.
fn revocations(world: &World) -> Vec<Value> {
    let events = world.events.events().into_iter();
    let events = events.filter(|event| {
        let kind = serde_json::to_value(&event.kind).unwrap();
        kind.get("session_revoked").is_some()
    });
    events
        .map(|event| {
            json!({
                "kind": serde_json::to_value(&event.kind).unwrap(),
                "outcome": format!("{:?}", event.outcome),
                "actor": format!("{:?}", event.actor),
                "subject": format!("{:?}", event.subject),
            })
        })
        .collect()
}

#[test]
fn plt_2_oap_14_the_confirmation_has_the_events_and_the_cookie_of_a_sign_out() {
    let world = World::new();
    // No session of the test has the same text as this identifier.
    let user = world.user(9, &[]);
    let call = |visitor: &Visitor, method: Method, path: &str| -> Response<Buffered> {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(CONTENT_TYPE, "application/json")
            .header(ORIGIN, fixtures::BASE_URL)
            .header("sec-fetch-site", "same-origin");
        visitor.send(
            &world,
            request.body(Buffered::from(b"{}".to_vec())).unwrap(),
        )
    };
    let cookies = |response: &Response<Buffered>| {
        let cookies = response.headers().get_all(SET_COOKIE).iter();
        let cookies = cookies.map(|value| value.to_str().unwrap().to_owned());
        cookies.collect::<Vec<_>>()
    };
    let signed_out = world.visitor(user);
    let session = sessions(&world, user)[0].to_string();
    let sign_out = call(&signed_out, Method::DELETE, "/v1/session");
    assert!(sign_out.status().is_success());
    let expected = revocations(&world);
    assert_eq!(expected.len(), 1);

    let visitor = world.visitor(user);
    let id = start(&world, &visitor, &form(&[]));
    let own = sessions(&world, user)[0].to_string();
    let confirmed = call(&visitor, Method::POST, &confirm_path(&id));
    assert_eq!(confirmed.status(), 200);
    assert_ne!(cookies(&sign_out), [""; 0]);
    assert_eq!(cookies(&confirmed), cookies(&sign_out));
    let seen = revocations(&world);
    assert_eq!(seen.len(), 2);
    let same = seen[1].to_string().replace(&own, &session);
    assert_eq!(same, expected[0].to_string());

    // A confirmation that ends no session has no event and no cookie.
    *visitor.session.borrow_mut() = None;
    let id = start(&world, &visitor, &form(&[]));
    let confirmed = call(&visitor, Method::POST, &confirm_path(&id));
    assert_eq!(confirmed.status(), 200);
    assert_eq!(cookies(&confirmed), [""; 0]);
    assert_eq!(revocations(&world).len(), 2);
}

#[test]
fn oap_12_oap_14_the_end_of_the_session_stops_its_grants_but_not_an_offline_grant() {
    let world = World::new();
    let client = world.client_with(|body| with(body, "token_format", json!("opaque")));
    let user = world.user(2, &[]);
    let visitor = world.visitor(user);
    let bound = tokens(&world, &client, &visitor, SCOPES);
    let offline = tokens(&world, &client, &visitor, OFFLINE);
    assert!(world.live(bound.access()).is_some());
    let id = start(&world, &visitor, &hint(bound.id()));
    assert_eq!(confirm(&world, &visitor, &id).body["session_ended"], true);
    assert!(world.live(bound.access()).is_none());
    let refused = world.refresh(&client, bound.refresh());
    assert_eq!(refused.error(), INVALID_GRANT);
    assert!(world.live(offline.access()).is_some());
    world.refresh(&client, offline.refresh()).ok();
}

#[test]
fn api_5_oap_14_the_confirmation_needs_the_origin_of_the_service() {
    let world = World::new();
    let user = world.user(2, &[]);
    let visitor = world.visitor(user);
    let id = start(&world, &visitor, &form(&[]));
    let send = |method: Method, origin: Option<&str>, site: &str| {
        let mut request = Request::builder()
            .method(method)
            .uri(confirm_path(&id))
            .header(CONTENT_TYPE, "application/json")
            .header("sec-fetch-site", site);
        if let Some(origin) = origin {
            request = request.header(ORIGIN, origin);
        }
        let body = Buffered::from(b"{}".to_vec());
        visitor.send(&world, request.body(body).unwrap()).status()
    };
    let own = Some(fixtures::BASE_URL);
    for (origin, site) in [
        (Some("https://app.example.com"), "cross-site"),
        (Some("null"), "cross-site"),
        (None, "cross-site"),
    ] {
        assert_eq!(send(Method::POST, origin, site), 403, "{origin:?} {site}");
    }
    assert_eq!(send(Method::GET, own, "same-origin"), 405);
    assert_eq!(sessions(&world, user).len(), 1);
    assert_eq!(send(Method::POST, own, "same-origin"), 200);
    assert_eq!(sessions(&world, user), []);
}

#[test]
fn aky_1_oap_14_an_api_key_cannot_use_the_routes() {
    let world = World::new();
    let user = world.user(2, &[]);
    let visitor = world.visitor(user);
    let id = start(&world, &visitor, &form(&[]));
    let script = Visitor::with_key(&world, user);
    *script.cookie.borrow_mut() = visitor.cookie.borrow().clone();
    assert_eq!(details(&world, &script, &id).code(), DENIED);
    assert_eq!(confirm(&world, &script, &id).code(), DENIED);
    assert_eq!(sessions(&world, user).len(), 1);
    assert_eq!(confirm(&world, &visitor, &id).status, 200);
}

#[test]
fn oap_14_a_change_of_the_client_removes_the_uri_or_the_request() {
    let world = World::new();
    let client = new_client(&world);
    let user = world.user(2, &[]);
    let visitor = world.visitor(user);
    let params = form(&[
        ("client_id", client.id.as_str()),
        ("post_logout_redirect_uri", BYE),
    ]);
    let id = start(&world, &visitor, &params);
    let changed = json!({"post_logout_redirect_uris": [OTHER_BYE]});
    let answer = client.admin.patch(&world, &client.path, &changed);
    assert_eq!(answer.status, 200);
    // The browser never goes to a URI that the client does not have now. The session ends.
    let expected = json!({"client_name": "Web", "ends_session": true});
    assert_eq!(details(&world, &visitor, &id).body, expected);
    let answer = confirm(&world, &visitor, &id);
    assert_eq!(
        (answer.status, answer.body),
        (200, json!({"session_ended": true}))
    );

    visitor.sign_in(&world, user);
    let id = start(
        &world,
        &visitor,
        &params.set("post_logout_redirect_uri", OTHER_BYE),
    );
    let deleted = client.admin.delete(&world, &client.path);
    assert!(deleted.status < 300, "{deleted:?}");
    assert_eq!(details(&world, &visitor, &id).code(), NOT_FOUND);
    assert_eq!(confirm(&world, &visitor, &id).code(), NOT_FOUND);
    assert_eq!(sessions(&world, user).len(), 1);
}

#[test]
fn oap_14_the_deletion_of_the_client_during_the_confirmation_ends_no_session() {
    let world = World::new();
    let client = new_client(&world);
    let user = world.user(2, &[]);
    let visitor = world.visitor(user);
    let params = form(&[("client_id", client.id.as_str())]);
    let id = start(&world, &visitor, &params);
    let session = sessions(&world, user)[0];
    let key: OAuthClientId = client.id.parse().unwrap();
    // The administrator deletes the client after the read of the confirmation.
    world.racing.before_write(move |store| {
        assert_eq!(now_or_never(store.delete_client(key)).unwrap(), Ok(true));
    });
    let request = Request::builder()
        .method(Method::POST)
        .uri(confirm_path(&id))
        .header(CONTENT_TYPE, "application/json")
        .header(ORIGIN, fixtures::BASE_URL)
        .header("sec-fetch-site", "same-origin");
    let request = request.body(Buffered::from(b"{}".to_vec())).unwrap();
    let response = visitor.send(&world, request);
    let cookies = response.headers().get_all(SET_COOKIE).iter().count();
    let body: Value = serde_json::from_slice(response.body().bytes()).unwrap();
    let answer = (response.status().as_u16(), &body["code"], cookies);
    assert_eq!(answer, (404, &json!("not_found"), 0));
    assert_eq!(sessions(&world, user), [session]);
    assert_eq!(revocations(&world).len(), 0);
}

#[test]
fn oap_14_a_write_that_fails_ends_no_session_and_emits_no_event() {
    let world = World::new();
    let user = world.user(2, &[]);
    let visitor = world.visitor(user);
    let id = start(&world, &visitor, &form(&[]));
    world.racing.fail_writes();
    assert_eq!(confirm(&world, &visitor, &id).code(), (500, "internal"));
    assert_eq!(sessions(&world, user).len(), 1);
    assert_eq!(revocations(&world).len(), 0);
}

#[test]
fn api_4_oap_14_a_request_of_a_different_site_reads_and_changes_no_session() {
    let world = World::new();
    let user = world.user(2, &[]);
    let visitor = world.visitor(user);
    let seen = || {
        let found = now_or_never(world.ports.store.list_sessions(user, world.at(0)));
        found.unwrap().unwrap()[0].0.last_seen_at
    };
    let before = seen();
    world.advance(86_400);
    for answer in [
        end(&world, &visitor, &form(&[])),
        end_form(&world, &visitor, &form(&[])),
    ] {
        id_of(&answer);
        assert_eq!(answer.cookies.len(), 1, "{answer:?}");
    }
    assert_eq!(seen(), before);
}

#[test]
fn pol_8_oap_14_no_event_no_error_and_no_debug_form_has_a_token() {
    let world = World::new();
    let client = new_client(&world);
    let visitor = world.visitor(world.user(2, &[]));
    let token = tokens(&world, &client, &visitor, SCOPES).id().to_owned();
    let params = hint(&token)
        .add("post_logout_redirect_uri", BYE)
        .add("state", "secret-state");
    let answer = end_form(&world, &visitor, &params);
    let id = id_of(&answer);
    let row = stored(&world, &id);
    let input: pqauth_oauth_provider::EndSessionInput =
        serde_json::from_value(json!({"id_token_hint": token, "state": "secret-state"})).unwrap();
    let output = pqauth_oauth_provider::LogoutOutput {
        session_ended: true,
        redirect_to: Some(pqauth_oauth_provider::RedirectUrl(String::from(
            "https://x.example?state=secret-state",
        ))),
    };
    let refused = end_form(&world, &visitor, &params.add("client_id", "x"));
    let page = details(&world, &visitor, &id);
    confirm(&world, &visitor, &id);
    let error = confirm(&world, &visitor, &id);
    let events = world.events.events();
    let kinds: Vec<_> = events.iter().map(|event| &event.kind).collect();
    let kinds = serde_json::to_string(&kinds).unwrap();
    let texts =
        format!("{row:?} {input:?} {output:?} {refused:?} {page:?} {error:?} {events:?} {kinds}");
    let cookie = visitor.cookie.borrow().clone().unwrap();
    for secret in [&token, &cookie, "secret-state"] {
        assert!(!texts.contains(secret), "{secret}: {texts}");
    }
    assert!(!answer.location.contains(&token) && !answer.location.contains("state"));

    let params = Params::new(&client).add("id_token_hint", &token);
    let id = visitor.start(&world, &params).parse().unwrap();
    let row = now_or_never(world.ports.store.find_authorization_request(id)).unwrap();
    let input: pqauth_oauth_provider::AuthorizeInput =
        serde_json::from_value(json!({"id_token_hint": token})).unwrap();
    let texts = format!("{row:?} {input:?}");
    assert!(!texts.contains(&token), "{texts}");
}
