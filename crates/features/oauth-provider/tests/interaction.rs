//! The routes of the authorization page: the details, `continue` and `decision` (OAP-7).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use pqauth_admin::store::{AdminStore as _, StoredBan, Target, Written};
use pqauth_core::session::SessionStore as _;
use pqauth_oauth_provider::store::{OAuthProviderStore as _, StoredClient, StoredResource};
use pqauth_testkit::{MemoryStore, now_or_never};
use pqauth_types::{ChallengeId, OAuthClientId, OAuthResourceId, Timestamp};
use serde_json::{Value, json};
use world::flow::{API, CALLBACK, Client, LIFE, Params, STATE, Visitor, pairs, pkce, target};
use world::tokens::{code_form, request};
use world::{Answer, CONFLICT, DENIED, ISSUER, NOT_FOUND, World, public, with};

const MALFORMED: (u16, &str) = (400, "malformed_request");

/// The answers of the three routes for one request.
fn three(world: &World, visitor: &Visitor, id: &str) -> [Answer; 4] {
    [
        visitor.details(world, id),
        visitor.resume(world, id),
        visitor.decide(world, id, true),
        visitor.decide(world, id, false),
    ]
}

fn all_give(world: &World, visitor: &Visitor, id: &str, expected: (u16, &str), name: &str) {
    for (n, answer) in three(world, visitor, id).iter().enumerate() {
        assert_eq!(answer.code(), expected, "{name}, route {n}");
    }
}

/// The redirect must have exactly this error, the state and the issuer.
fn assert_refused(answer: &Answer, error: &str, name: &str) {
    let expected = [("error", error), ("iss", ISSUER), ("state", STATE)]
        .map(|(name, value)| (name.to_owned(), value.to_owned()));
    assert_eq!(target(answer.redirect_to()), CALLBACK, "{name}");
    assert_eq!(pairs(answer.redirect_to()), expected, "{name}");
}

/// A request for the resource [`API`] with two scopes.
fn for_resource(client: &Client) -> Params {
    Params::new(client)
        .set("scope", "openid project:read")
        .add("resource", API)
}

fn first_party(world: &World) -> Client {
    world.client_with(|body| with(body, "consent_policy", json!("first_party")))
}

#[test]
fn oap_7_the_details_need_the_cookie_but_no_session() {
    let world = World::new();
    let client = world.client();
    let visitor = Visitor::new();
    let id = visitor.start(&world, &for_resource(&client));
    let expected = json!({
        "request_id": id,
        "client_id": client.id,
        "client_name": "Web",
        "redirect_host": "app.example.com",
        "resource": API,
        "resource_name": "API",
        "scopes": ["openid", "project:read"],
    });
    let answer = visitor.details(&world, &id);
    assert_eq!((answer.status, &answer.body), (200, &expected));
    // The same data comes with each answer of `continue` that is not a redirect.
    let answer = visitor.resume(&world, &id);
    let body = json!({"status": "sign_in_required", "request": expected});
    assert_eq!((answer.status, &answer.body), (200, &body));
    visitor.sign_in(&world, world.user(2, &[]));
    let answer = visitor.resume(&world, &id);
    let body = json!({"status": "consent_required", "request": expected});
    assert_eq!((answer.status, &answer.body), (200, &body));
}

#[test]
fn oap_7_the_details_of_the_issuer_have_no_resource_name() {
    let world = World::new();
    let client = world.client();
    let visitor = Visitor::new();
    let answer = visitor.details(&world, &visitor.start(&world, &Params::new(&client)));
    assert_eq!(answer.body["resource"], ISSUER);
    assert!(answer.body.get("resource_name").is_none());
}

#[test]
fn oap_7_the_details_show_the_host_of_the_redirect_uri() {
    let world = World::new();
    let uris = json!([
        "https://app.example.com:8443/cb",
        "http://127.0.0.1/cb",
        "http://[::1]/cb",
        "com.example.app:/cb",
    ]);
    let client = world.client_with(|body| {
        let native = with(public(), "redirect_uris", uris);
        with(native, "scopes", body["scopes"].clone())
    });
    let visitor = Visitor::new();
    for (uri, host) in [
        ("https://app.example.com:8443/cb", json!("app.example.com")),
        ("http://127.0.0.1:49152/cb", json!("127.0.0.1")),
        ("http://[::1]:1/cb", json!("[::1]")),
        // A private-use scheme has no host.
        ("com.example.app:/cb", Value::Null),
    ] {
        let id = visitor.start(&world, &Params::with_redirect(&client, uri));
        let body = visitor.details(&world, &id).body;
        assert_eq!(body["redirect_host"], host, "{uri}");
        assert_eq!(body.get("redirect_host").is_some(), !host.is_null());
    }
}

#[test]
fn oap_7_the_page_goes_from_the_sign_in_to_the_consent_and_to_the_code() {
    let world = World::new();
    let client = world.client();
    let user = world.user(2, &[]);
    let visitor = Visitor::new();
    let params = for_resource(&client).add("nonce", "n-1");
    let id = visitor.start(&world, &params);
    assert_eq!(
        visitor.resume(&world, &id).status_text(),
        "sign_in_required"
    );
    world.advance(5);
    visitor.sign_in(&world, user);
    let signed_in = world.at(0);
    world.advance(5);
    assert_eq!(
        visitor.resume(&world, &id).status_text(),
        "consent_required"
    );
    assert_eq!(world.consent(user, &client, Some(&client.resource)), None);
    let answer = visitor.decide(&world, &id, true);
    let text = answer.code_of_redirect();
    assert!(text.starts_with("pqc_"), "{text}");
    let expected = [("code", text.as_str()), ("iss", ISSUER), ("state", STATE)]
        .map(|(name, value)| (name.to_owned(), value.to_owned()));
    assert_eq!(target(answer.redirect_to()), CALLBACK);
    assert_eq!(pairs(answer.redirect_to()), expected);
    assert_eq!(answer.body.as_object().unwrap().len(), 2, "{answer:?}");

    // The code has each value that the token endpoint must compare.
    let (owner, code) = world.code(&text).unwrap();
    assert_eq!(owner, user);
    assert_eq!(code.client_id.to_string(), client.id);
    assert_eq!(code.redirect_uri, CALLBACK);
    let resource = code.resource_id.map(|id| id.to_string());
    assert_eq!(resource.as_deref(), Some(client.resource.as_str()));
    assert_eq!(code.scopes, ["openid", "project:read"]);
    assert_eq!(
        pqauth_codec::base64url::encode(&code.code_challenge),
        pkce()
    );
    assert_eq!(code.nonce.as_deref(), Some("n-1"));
    assert_eq!(code.authenticated_at, signed_in);
    let sessions = now_or_never(world.ports.store.list_sessions(user, world.at(0)));
    let session = sessions.unwrap().unwrap()[0].0.id;
    assert_eq!(code.session_id, session);

    let consent = world
        .consent(user, &client, Some(&client.resource))
        .unwrap();
    assert_eq!(consent.scopes, ["openid", "project:read"]);
    all_give(&world, &visitor, &id, NOT_FOUND, "a second call");
}

#[test]
fn oap_7_a_second_request_with_the_consent_asks_nothing() {
    let world = World::new();
    let client = world.client();
    let visitor = world.visitor(world.user(2, &[]));
    let first = visitor.code(&world, &for_resource(&client));
    let id = visitor.start(&world, &for_resource(&client));
    let answer = visitor.resume(&world, &id);
    let second = answer.code_of_redirect();
    assert_ne!(first, second);
    assert!(world.code(&second).is_some());
    all_give(&world, &visitor, &id, NOT_FOUND, "a second call");
}

#[test]
fn oap_7_a_refusal_gives_access_denied_and_consumes_the_request() {
    let world = World::new();
    let client = world.client();
    let user = world.user(2, &[]);
    let visitor = world.visitor(user);
    let id = visitor.start(&world, &Params::new(&client));
    assert_refused(
        &visitor.decide(&world, &id, false),
        "access_denied",
        "no consent",
    );
    assert_eq!(world.consent(user, &client, None), None);
    all_give(&world, &visitor, &id, NOT_FOUND, "a second call");
    // The user can also refuse when the consent has each scope.
    visitor.code(&world, &Params::new(&client));
    let id = visitor.start(&world, &Params::new(&client));
    assert_refused(
        &visitor.decide(&world, &id, false),
        "access_denied",
        "a consent",
    );
}

#[test]
fn oap_7_a_redirect_without_a_state_has_no_state() {
    let world = World::new();
    let client = world.client();
    let visitor = world.visitor(world.user(2, &[]));
    let params = Params::new(&client).without("state");
    for (approve, name) in [(true, "code"), (false, "error")] {
        let id = visitor.start(&world, &params);
        let answer = visitor.decide(&world, &id, approve);
        let names: Vec<_> = pairs(answer.redirect_to())
            .into_iter()
            .map(|p| p.0)
            .collect();
        assert_eq!(names, [name, "iss"]);
    }
}

#[test]
fn oap_7_a_decision_must_have_a_boolean() {
    let world = World::new();
    let client = world.client();
    let visitor = world.visitor(world.user(2, &[]));
    let id = visitor.start(&world, &Params::new(&client));
    let path = format!("{}/{id}/decision", world::flow::REQUESTS);
    for body in [
        json!({}),
        json!({"approve": "true"}),
        json!({"approve": null}),
    ] {
        let answer = visitor.call(&world, &http::Method::POST, &path, &body);
        assert_eq!(answer.code(), (422, "validation_failed"), "{body}");
    }
    visitor.decide(&world, &id, true).code_of_redirect();
}

#[test]
fn oap_7_a_different_browser_gets_not_found_for_each_route() {
    let world = World::new();
    let client = world.client();
    let user = world.user(2, &[]);
    let visitor = world.visitor(user);
    let id = visitor.start(&world, &Params::new(&client));
    let cookie = visitor.cookie.borrow().clone();

    all_give(&world, &world.visitor(user), &id, NOT_FOUND, "no cookie");
    let other = world.visitor(user);
    other.start(&world, &Params::new(&client));
    all_give(&world, &other, &id, NOT_FOUND, "a different cookie");
    for value in ["", "x", "pqc_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"] {
        *other.cookie.borrow_mut() = Some(value.to_owned());
        all_give(&world, &other, &id, NOT_FOUND, value);
    }
    let unknown = world.visitor(user).start(&world, &Params::new(&client));
    all_give(&world, &visitor, &unknown, NOT_FOUND, "a different request");
    let unknown = ChallengeId::new(world.at(0), [9; 10]).unwrap().to_string();
    all_give(&world, &visitor, &unknown, NOT_FOUND, "no such request");
    all_give(&world, &visitor, "x", MALFORMED, "not an identifier");
    // The wrong calls consumed nothing.
    *visitor.cookie.borrow_mut() = cookie;
    visitor.decide(&world, &id, true).code_of_redirect();
}

#[test]
fn oap_7_two_tabs_of_one_browser_each_complete_a_request() {
    let world = World::new();
    let client = world.client();
    let visitor = world.visitor(world.user(2, &[]));
    let first = visitor.start(&world, &Params::new(&client).set("state", "1"));
    let second = visitor.start(&world, &for_resource(&client).set("state", "2"));
    for (id, state) in [(second, "2"), (first, "1")] {
        assert_eq!(
            visitor.resume(&world, &id).status_text(),
            "consent_required"
        );
        let answer = visitor.decide(&world, &id, true);
        assert!(world.code(&answer.code_of_redirect()).is_some());
        assert_eq!(world::flow::query(answer.redirect_to())["state"], state);
    }
}

#[test]
fn oap_7_a_request_stops_after_thirty_minutes() {
    let world = World::new();
    let client = world.client();
    let visitor = world.visitor(world.user(2, &[]));
    let first = visitor.start(&world, &Params::new(&client));
    let second = visitor.start(&world, &Params::new(&client));
    world.advance(LIFE.as_secs() - 1);
    visitor.decide(&world, &first, true).code_of_redirect();
    world.advance(1);
    all_give(&world, &visitor, &second, NOT_FOUND, "the request expired");
}

#[test]
fn api_5_oap_7_continue_is_a_request_of_the_page_and_extends_the_session() {
    let world = World::new();
    let client = world.client();
    let user = world.user(2, &[]);
    let visitor = world.visitor(user);
    world.advance(86_400);
    let id = visitor.start(&world, &Params::new(&client));
    visitor.resume(&world, &id);
    let sessions = now_or_never(world.ports.store.list_sessions(user, world.at(0)));
    assert_eq!(sessions.unwrap().unwrap()[0].0.last_seen_at, world.at(0));
}

/// How the user authenticates after the request.
#[derive(Debug, Clone, Copy)]
enum Again {
    SignIn,
    StepUp,
}

const AGAIN: [Again; 2] = [Again::SignIn, Again::StepUp];

/// Examines one prompt that makes a new authentication necessary.
fn must_authenticate_again(params: impl Fn(&Client) -> Params, after_sign_in: u64) {
    for again in AGAIN {
        let world = World::new();
        let client = world.client();
        let user = world.user(2, &[]);
        let visitor = world.visitor(user);
        // The consent exists. Thus only the authentication can stop the request.
        visitor.code(&world, &Params::new(&client));
        world.advance(after_sign_in);
        let id = visitor.start(&world, &params(&client));
        world.advance(1);
        for approve in [true, false] {
            let answer = visitor.decide(&world, &id, approve);
            assert_eq!(answer.status_text(), "sign_in_required", "{again:?}");
        }
        let answer = visitor.resume(&world, &id);
        assert_eq!(answer.status_text(), "sign_in_required", "{again:?}");
        assert_eq!(answer.body["request"]["client_name"], "Web");
        match again {
            Again::SignIn => visitor.sign_in(&world, user),
            Again::StepUp => visitor.step_up(&world),
        }
        let code = visitor.resume(&world, &id).code_of_redirect();
        let (_, code) = world.code(&code).unwrap();
        assert_eq!(code.authenticated_at, world.at(0), "{again:?}");
    }
}

#[test]
fn oap_7_prompt_login_needs_an_authentication_after_the_request() {
    must_authenticate_again(|client| Params::new(client).add("prompt", "login"), 10);
    // The sign-in at the time of the request is not later than the request.
    must_authenticate_again(|client| Params::new(client).add("prompt", "login"), 0);
}

#[test]
fn oap_7_prompt_select_account_has_the_effect_of_login() {
    let params = |client: &Client| Params::new(client).add("prompt", "select_account");
    must_authenticate_again(params, 10);
}

#[test]
fn oap_7_max_age_needs_a_new_authentication_after_its_limit() {
    let max_age = |value| move |client: &Client| Params::new(client).add("max_age", value);
    must_authenticate_again(max_age("60"), 61);
    must_authenticate_again(max_age("0"), 1);
}

#[test]
fn oap_7_max_age_accepts_an_authentication_at_its_limit() {
    for (max_age, age) in [("60", 60), ("60", 0), ("0", 0), ("4294967295", 86_400)] {
        let world = World::new();
        let client = world.client();
        let visitor = world.visitor(world.user(2, &[]));
        visitor.code(&world, &Params::new(&client));
        world.advance(age);
        let params = Params::new(&client).add("max_age", max_age);
        let id = visitor.start(&world, &params);
        // The time after the request does not count.
        world.advance(600);
        visitor.resume(&world, &id).code_of_redirect();
    }
}

#[test]
fn oap_7_prompt_consent_always_asks() {
    for first in [false, true] {
        let world = World::new();
        let client = if first {
            first_party(&world)
        } else {
            world.client()
        };
        let user = world.user(2, &[]);
        let visitor = world.visitor(user);
        let params = Params::new(&client).add("prompt", "consent");
        visitor.code(&world, &params);
        // Also with a consent that has each scope.
        visitor.code(&world, &params);
        // With `login`, the sign-in comes first.
        let params = params.set("prompt", "consent login");
        let id = visitor.start(&world, &params);
        let answer = visitor.resume(&world, &id);
        assert_eq!(answer.status_text(), "sign_in_required");
        world.advance(1);
        visitor.sign_in(&world, user);
        let answer = visitor.resume(&world, &id);
        assert_eq!(answer.status_text(), "consent_required");
        visitor.decide(&world, &id, true).code_of_redirect();
    }
}

#[test]
fn oap_7_prompt_none_never_asks() {
    let world = World::new();
    let client = world.client();
    let user = world.user(2, &[]);
    let visitor = Visitor::new();
    let params = Params::new(&client).add("prompt", "none");
    let refused = |error: &str, params: &Params, visitor: &Visitor| {
        for decide in [None, Some(true), Some(false)] {
            let id = visitor.start(&world, params);
            let answer = match decide {
                None => visitor.resume(&world, &id),
                Some(approve) => visitor.decide(&world, &id, approve),
            };
            assert_refused(&answer, error, error);
            all_give(&world, visitor, &id, NOT_FOUND, "a second call");
        }
    };
    refused("login_required", &params, &visitor);
    visitor.sign_in(&world, user);
    refused("consent_required", &params, &visitor);
    assert_eq!(world.consent(user, &client, None), None);
    visitor.code(&world, &Params::new(&client));
    world.advance(61);
    let old = params.clone().add("max_age", "60");
    refused("login_required", &old, &visitor);
    let id = visitor.start(&world, &params);
    visitor.resume(&world, &id).code_of_redirect();
}

#[test]
fn oap_7_a_first_party_client_asks_for_no_consent() {
    let world = World::new();
    let client = first_party(&world);
    let user = world.user(2, &[]);
    let visitor = world.visitor(user);
    for params in [
        Params::new(&client),
        Params::new(&client).add("prompt", "none"),
    ] {
        let id = visitor.start(&world, &params);
        visitor.resume(&world, &id).code_of_redirect();
    }
    assert_eq!(world.consent(user, &client, None), None);
    assert_eq!(world.consent_events(), []);
}

#[test]
fn oap_7_a_first_party_client_with_offline_access_writes_the_consent() {
    let world = World::new();
    let client = first_party(&world);
    let user = world.user(2, &[]);
    let visitor = world.visitor(user);
    let params = Params::new(&client).set("scope", "openid offline_access");
    let id = visitor.start(&world, &params);
    visitor.resume(&world, &id).code_of_redirect();
    let consent = world.consent(user, &client, None).unwrap();
    assert_eq!(consent.scopes, ["offline_access", "openid"]);
    assert_eq!(world.consent_events().len(), 1);
    // The second request changes nothing.
    let id = visitor.start(&world, &params);
    visitor.resume(&world, &id).code_of_redirect();
    assert_eq!(world.consent(user, &client, None), Some(consent));
    assert_eq!(world.consent_events().len(), 1);
}

#[test]
fn oap_7_a_consent_with_fewer_scopes_or_of_something_else_asks_again() {
    let world = World::new();
    let client = world.client();
    let user = world.user(2, &[]);
    let visitor = world.visitor(user);
    visitor.code(&world, &Params::new(&client).set("scope", "openid email"));
    let status = |visitor: &Visitor, params: &Params| {
        let id = visitor.start(&world, params);
        visitor.resume(&world, &id).status_text().to_owned()
    };
    let base = Params::new(&client);
    // The consent has all the scopes, or more.
    for scope in ["openid", "email", "email openid"] {
        assert_eq!(
            status(&visitor, &base.clone().set("scope", scope)),
            "redirect"
        );
    }
    let more = base.clone().set("scope", "openid offline_access");
    assert_eq!(status(&visitor, &more), "consent_required");
    let other = base.clone().add("resource", API);
    assert_eq!(status(&visitor, &other), "consent_required");
    let second_user = world.visitor(world.user(3, &[]));
    assert_eq!(status(&second_user, &base), "consent_required");
    // The new decision adds its scopes.
    visitor.code(&world, &more);
    let consent = world.consent(user, &client, None).unwrap();
    assert_eq!(consent.scopes, ["email", "offline_access", "openid"]);
    let all = base.set("scope", "email offline_access openid");
    assert_eq!(status(&visitor, &all), "redirect");
}

#[test]
fn oap_7_a_consent_does_not_stop_with_the_session() {
    let world = World::new();
    let client = world.client();
    let user = world.user(2, &[]);
    world.visitor(user).code(&world, &Params::new(&client));
    let store = &world.ports.store;
    now_or_never(store.delete_sessions(user, None))
        .unwrap()
        .unwrap();
    let visitor = world.visitor(user);
    let id = visitor.start(&world, &Params::new(&client));
    visitor.resume(&world, &id).code_of_redirect();
}

#[test]
fn plt_2_oap_7_a_decision_emits_consent_granted_when_it_changes_the_consent() {
    let world = World::new();
    let client = world.client();
    let user = world.user(2, &[]);
    let visitor = world.visitor(user);
    let id = visitor.start(&world, &for_resource(&client));
    visitor.resume(&world, &id);
    assert_eq!(world.consent_events(), []);
    visitor.decide(&world, &id, true).code_of_redirect();
    let payload = |resource: Value, scopes: Value| {
        let payload = json!({
            "client_id": client.id, "resource_id": resource, "scopes": scopes,
        });
        (String::from("consent_granted"), payload)
    };
    let first = payload(json!(client.resource), json!(["openid", "project:read"]));
    assert_eq!(world.consent_events(), core::slice::from_ref(&first));
    let events = world.events.events();
    assert_eq!(events.last().unwrap().subject, Some(user.into()));
    // The same scopes change nothing, and a refusal changes nothing.
    visitor.code(&world, &for_resource(&client).add("prompt", "consent"));
    let id = visitor.start(&world, &Params::new(&client));
    visitor.decide(&world, &id, false);
    assert_eq!(world.consent_events(), core::slice::from_ref(&first));
    visitor.code(&world, &Params::new(&client));
    let second = payload(Value::Null, json!(["openid"]));
    assert_eq!(world.consent_events(), [first, second]);
}

#[test]
fn plt_2_oap_7_a_write_that_fails_emits_no_event_and_consumes_nothing() {
    let world = World::new();
    let client = world.client();
    let visitor = world.visitor(world.user(2, &[]));
    let id = visitor.start(&world, &Params::new(&client));
    let request: ChallengeId = id.parse().unwrap();
    world.racing.fail_writes();
    let answer = visitor.decide(&world, &id, true);
    assert_eq!(answer.code(), (500, "internal"));
    assert_eq!(world.consent_events(), []);
    let found = now_or_never(world.ports.store.find_authorization_request(request));
    let (challenge, _) = found.unwrap().unwrap().unwrap();
    assert_eq!(challenge.consumed_at, None);
}

type Edit = fn(&World, &Client);

/// Each change of an administrator that makes a request for the resource invalid.
const CHANGES: [(&str, Edit); 7] = [
    ("the client is deleted", |world, client| {
        assert_eq!(client.admin.delete(world, &client.path).status, 204);
    }),
    ("the resource is deleted", |world, client| {
        assert_eq!(
            client.admin.delete(world, &client.resource_path).status,
            204
        );
    }),
    ("the client loses the redirect URI", |world, client| {
        edit(
            world,
            client,
            &json!({"redirect_uris": ["https://app.example.com/other"]}),
        );
    }),
    ("the client loses a scope", |world, client| {
        edit(world, client, &json!({"scopes": ["openid"]}));
    }),
    ("the client loses the resource", |world, client| {
        edit(world, client, &json!({"resources": []}));
    }),
    ("the client loses the code grant", |world, client| {
        edit(
            world,
            client,
            &json!({"grant_types": ["client_credentials"]}),
        );
    }),
    ("the resource loses a scope", |world, client| {
        let body = json!({"scopes": ["project:write"]});
        let answer = client.admin.patch(world, &client.resource_path, &body);
        assert_eq!(answer.status, 200, "{answer:?}");
    }),
];

fn edit(world: &World, client: &Client, body: &Value) {
    let answer = client.admin.patch(world, &client.path, body);
    assert_eq!(answer.status, 200, "{answer:?}");
}

#[test]
fn oap_7_a_request_that_is_not_valid_now_gives_not_found() {
    for (name, change) in CHANGES {
        for has_consent in [false, true] {
            let world = World::new();
            let client = world.client();
            let visitor = world.visitor(world.user(2, &[]));
            if has_consent {
                visitor.code(&world, &for_resource(&client));
            }
            let id = visitor.start(&world, &for_resource(&client));
            assert_eq!(visitor.details(&world, &id).status, 200);
            change(&world, &client);
            all_give(&world, &visitor, &id, NOT_FOUND, name);
        }
    }
}

#[test]
fn oap_7_offline_access_stops_with_the_refresh_grant() {
    let world = World::new();
    let client = world.client();
    let visitor = world.visitor(world.user(2, &[]));
    let params = Params::new(&client).set("scope", "openid offline_access");
    let id = visitor.start(&world, &params);
    let plain = visitor.start(&world, &Params::new(&client));
    edit(
        &world,
        &client,
        &json!({"grant_types": ["authorization_code"]}),
    );
    all_give(&world, &visitor, &id, NOT_FOUND, "the refresh grant");
    visitor.decide(&world, &plain, true).code_of_redirect();
}

#[test]
fn oap_7_a_change_of_the_client_that_keeps_the_request_valid_stops_nothing() {
    let world = World::new();
    let client = world.client();
    let visitor = world.visitor(world.user(2, &[]));
    let id = visitor.start(&world, &for_resource(&client));
    edit(&world, &client, &json!({"name": "New name"}));
    let body = visitor.details(&world, &id).body;
    assert_eq!(body["client_name"], "New name");
    visitor.decide(&world, &id, true).code_of_redirect();
}

type Rows<'a> = (&'a MemoryStore, &'a StoredClient, &'a StoredResource);

/// The time of a change is always after the last change (OAP-11).
fn next_time(last: Timestamp) -> Timestamp {
    Timestamp::from_unix_micros(last.unix_micros() + 1).unwrap()
}

fn rewrite(store: &MemoryStore, seen: &StoredClient, change: impl FnOnce(&mut StoredClient)) {
    let mut new = seen.clone();
    new.updated_at = next_time(seen.updated_at);
    change(&mut new);
    now_or_never(store.update_client(seen, &new))
        .unwrap()
        .unwrap();
}

/// The same changes, directly in the store.
type Race = (&'static str, fn(Rows<'_>));

const RACES: [Race; 7] = [
    ("the client is deleted", |(store, client, _)| {
        now_or_never(store.delete_client(client.id))
            .unwrap()
            .unwrap();
    }),
    ("the resource is deleted", |(store, _, resource)| {
        now_or_never(store.delete_resource(resource.id))
            .unwrap()
            .unwrap();
    }),
    ("the client loses the redirect URI", |(store, client, _)| {
        rewrite(store, client, |new| {
            new.redirect_uris = vec![String::from("https://app.example.com/other")];
        });
    }),
    ("the client loses a scope", |(store, client, _)| {
        rewrite(store, client, |new| {
            new.scopes.retain(|scope| scope == "openid");
        });
    }),
    ("the client loses the resource", |(store, client, _)| {
        rewrite(store, client, |new| new.resources.clear());
    }),
    ("the client loses the code grant", |(store, client, _)| {
        rewrite(store, client, |new| new.grants.authorization_code = false);
    }),
    ("the resource loses a scope", |(store, _, resource)| {
        let mut new = resource.clone();
        new.scopes.clear();
        new.updated_at = next_time(resource.updated_at);
        now_or_never(store.update_resource(resource, &new))
            .unwrap()
            .unwrap();
    }),
];

#[test]
fn oap_7_a_change_between_the_read_and_the_write_gives_not_found() {
    for (name, change) in RACES {
        let world = World::new();
        let client = world.client();
        let user = world.user(2, &[]);
        let visitor = world.visitor(user);
        let id = visitor.start(&world, &for_resource(&client));
        let client_id: OAuthClientId = client.id.parse().unwrap();
        let resource_id: OAuthResourceId = client.resource.parse().unwrap();
        world.racing.before_write(move |store| {
            let seen = now_or_never(store.find_client(client_id)).unwrap().unwrap();
            let resource = now_or_never(store.find_resource(resource_id)).unwrap();
            change((store, &seen.unwrap(), &resource.unwrap().unwrap()));
        });
        let answer = visitor.decide(&world, &id, true);
        assert_eq!(answer.code(), NOT_FOUND, "{name}");
        assert_eq!(world.racing.writes(), 5, "{name}");
        assert_eq!(world.consent_events(), [], "{name}");
    }
}

#[test]
fn oap_7_the_session_ends_before_the_decision() {
    let world = World::new();
    let client = world.client();
    let user = world.user(2, &[]);
    let visitor = world.visitor(user);
    let id = visitor.start(&world, &Params::new(&client));
    now_or_never(world.ports.store.delete_sessions(user, None))
        .unwrap()
        .unwrap();
    let answer = visitor.decide(&world, &id, true);
    assert_eq!(answer.status_text(), "sign_in_required");
    // The request stays. The user signs in again and decides.
    visitor.sign_in(&world, user);
    visitor.decide(&world, &id, true).code_of_redirect();
}

#[test]
fn oap_7_the_session_ends_between_the_read_and_the_write() {
    let world = World::new();
    let client = world.client();
    let user = world.user(2, &[]);
    let visitor = world.visitor(user);
    let id = visitor.start(&world, &Params::new(&client));
    world.racing.before_write(move |store| {
        now_or_never(store.delete_sessions(user, None))
            .unwrap()
            .unwrap();
    });
    let answer = visitor.decide(&world, &id, true);
    assert_eq!(answer.status_text(), "sign_in_required");
    assert_eq!(world.consent(user, &client, None), None);
    assert_eq!(world.consent_events(), []);
}

#[test]
fn oap_7_the_user_removes_the_consent_between_the_read_and_the_write() {
    let world = World::new();
    let client = world.client();
    let user = world.user(2, &[]);
    let visitor = world.visitor(user);
    visitor.code(&world, &Params::new(&client));
    let consent = world.consent(user, &client, None).unwrap().id;
    let id = visitor.start(&world, &Params::new(&client));
    world.racing.before_write(move |store| {
        now_or_never(store.delete_consent(user, consent))
            .unwrap()
            .unwrap();
    });
    let answer = visitor.resume(&world, &id);
    assert_eq!(answer.status_text(), "consent_required");
    assert_eq!(world.consent(user, &client, None), None);
    // An explicit approval writes the consent again.
    visitor.decide(&world, &id, true).code_of_redirect();
    assert!(world.consent(user, &client, None).is_some());
}

#[test]
fn oap_7_a_client_that_changes_at_each_attempt_gives_conflict() {
    let world = World::new();
    let client = world.client();
    let visitor = world.visitor(world.user(2, &[]));
    let id = visitor.start(&world, &Params::new(&client));
    let client_id: OAuthClientId = client.id.parse().unwrap();
    let mut count = 0;
    world.racing.before_write(move |store| {
        let found = now_or_never(store.find_client(client_id)).unwrap();
        count += 1;
        rewrite(store, &found.unwrap().unwrap(), |new| {
            new.name = format!("Name {count}");
        });
    });
    assert_eq!(visitor.decide(&world, &id, true).code(), CONFLICT);
    assert_eq!(world.consent_events(), []);
}

#[test]
fn aky_1_oap_7_an_api_key_cannot_use_the_routes() {
    let world = World::new();
    let client = world.client();
    let user = world.user(2, &[]);
    let visitor = world.visitor(user);
    let id = visitor.start(&world, &Params::new(&client));
    let script = Visitor::with_key(&world, user);
    *script.cookie.borrow_mut() = visitor.cookie.borrow().clone();
    all_give(&world, &script, &id, DENIED, "an API key");
}

#[test]
fn adm_2_oap_7_a_user_with_a_disabled_account_gets_no_code() {
    let world = World::new();
    let client = first_party(&world);
    let user = world.user(2, &[]);
    let target = Target {
        user,
        roles: &[],
        authority: None,
        seen: None,
    };
    let ban = StoredBan {
        reason: String::from("x"),
        expires_at: None,
        banned_by: None,
        created_at: world.at(0),
    };
    let banned = now_or_never(world.ports.store.ban_user(target, &ban)).unwrap();
    assert!(matches!(banned, Ok(Written::Done(_))));
    // The ban deleted the sessions. This session shows the second check.
    let visitor = world.visitor(user);
    let id = visitor.start(&world, &Params::new(&client));
    for answer in [
        visitor.resume(&world, &id),
        visitor.decide(&world, &id, true),
    ] {
        assert_eq!(answer.status_text(), "sign_in_required");
    }
    let id = visitor.start(&world, &Params::new(&client).add("prompt", "none"));
    assert_refused(&visitor.resume(&world, &id), "login_required", "the ban");
}

#[test]
fn pol_8_oap_7_no_event_and_no_debug_form_has_a_secret() {
    let world = World::new();
    let client = world.client();
    let visitor = world.visitor(world.user(2, &[]));
    let params = Params::new(&client)
        .set("state", "secret-state")
        .add("nonce", "secret-nonce");
    let id = visitor.start(&world, &params);
    let code = visitor.decide(&world, &id, true).code_of_redirect();
    let cookie = visitor.cookie.borrow().clone().unwrap();
    let (_, row) = world.code(&code).unwrap();
    let found = now_or_never(
        world
            .ports
            .store
            .find_authorization_request(id.parse().unwrap()),
    );
    let events = world.events.events();
    let output = pqauth_oauth_provider::InteractionOutput {
        status: pqauth_oauth_provider::InteractionStatus::Redirect,
        request: None,
        redirect_to: Some(pqauth_oauth_provider::RedirectUrl(format!(
            "https://x.example?code={code}"
        ))),
    };
    let input: pqauth_oauth_provider::AuthorizeInput =
        serde_json::from_value(json!({"state": "secret-state", "nonce": "secret-nonce"})).unwrap();
    let texts = format!(
        "{events:?} {} {row:?} {found:?} {output:?} {input:?}",
        serde_json::to_string(&events.iter().map(|event| &event.kind).collect::<Vec<_>>()).unwrap()
    );
    let error = format!("{:?}", visitor.decide(&world, &id, true));
    for secret in [&code, &cookie, "secret-state", "secret-nonce"] {
        assert!(!texts.contains(secret), "{secret}: {texts}");
        assert!(!error.contains(secret), "{secret}: {error}");
    }
}

/// Gives an ID token of `client` for a new authorization of `visitor`.
fn id_token(world: &World, client: &Client, visitor: &Visitor) -> String {
    let id = visitor.start(world, &request(client, "openid").without("resource"));
    let code = visitor.decide(world, &id, true).code_of_redirect();
    world.token(client, &code_form(&code)).ok().id().to_owned()
}

#[test]
fn oap_14_a_hint_of_the_signed_in_user_changes_nothing() {
    for subject_type in ["public", "pairwise"] {
        let world = World::new();
        let client = world.client_with(|body| with(body, "subject_type", json!(subject_type)));
        let user = world.user(2, &[]);
        let visitor = world.visitor(user);
        let token = id_token(&world, &client, &visitor);
        // A later session of the same user also has the subject of the hint. The token expired.
        world.advance(86_400);
        visitor.sign_in(&world, user);
        let params = Params::new(&client).add("id_token_hint", &token);
        for params in [params.clone(), params.add("prompt", "none")] {
            let id = visitor.start(&world, &params);
            let answer = visitor.resume(&world, &id);
            assert!(world.code(&answer.code_of_redirect()).is_some());
        }
    }
}

#[test]
fn oap_14_a_hint_of_a_different_user_acts_as_no_session() {
    for subject_type in ["public", "pairwise"] {
        let world = World::new();
        let client = world.client_with(|body| with(body, "subject_type", json!(subject_type)));
        let (user, other) = (world.user(2, &[]), world.user(3, &[]));
        let token = id_token(&world, &client, &world.visitor(user));
        let visitor = world.visitor(other);
        // The other user also has a consent. Thus only the hint stops the code.
        id_token(&world, &client, &visitor);
        let params = Params::new(&client).add("id_token_hint", &token);
        let none = visitor.start(&world, &params.clone().add("prompt", "none"));
        let answer = visitor.resume(&world, &none);
        assert_refused(&answer, "login_required", subject_type);

        let id = visitor.start(&world, &params);
        for answer in [
            visitor.resume(&world, &id),
            visitor.decide(&world, &id, true),
            visitor.decide(&world, &id, false),
        ] {
            assert_eq!(answer.status_text(), "sign_in_required", "{subject_type}");
        }
        // The correct user signs in between the two steps.
        visitor.sign_in(&world, user);
        let code = visitor.resume(&world, &id).code_of_redirect();
        assert_eq!(world.code(&code).unwrap().0, user);
    }
}

#[test]
fn oap_14_a_different_user_who_signs_in_after_the_request_gets_no_code() {
    let world = World::new();
    let client = world.client();
    let (user, other) = (world.user(2, &[]), world.user(3, &[]));
    let visitor = world.visitor(user);
    let token = id_token(&world, &client, &visitor);
    let id = visitor.start(&world, &Params::new(&client).add("id_token_hint", &token));
    visitor.sign_in(&world, other);
    for answer in [
        visitor.resume(&world, &id),
        visitor.decide(&world, &id, true),
    ] {
        assert_eq!(answer.status_text(), "sign_in_required");
    }
    assert_eq!(world.consent(other, &client, None), None);
}
