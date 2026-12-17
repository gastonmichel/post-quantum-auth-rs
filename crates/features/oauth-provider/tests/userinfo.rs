//! `GET` and `POST /oauth2/userinfo` (OAP-13, RFC 6750).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use http::Method;
use http::header::CACHE_CONTROL;
use pqauth_core::contracts::KernelEvent;
use pqauth_core::session::SessionStore as _;
use pqauth_core::user::{User, UserStore as _};
use pqauth_oauth_provider::store::OAuthProviderStore as _;
use pqauth_testkit::conformance::ConformanceStore as _;
use pqauth_testkit::{fixtures, now_or_never};
use pqauth_types::{Email, UserId};
use serde_json::json;
use world::endpoints::*;
use world::flow::{Params, Visitor};
use world::tokens::*;
use world::{World, with};

#[test]
fn oap_13_userinfo_gives_the_subject_of_the_id_token() {
    let world = World::new();
    let client = world.client();
    let tokens = world.issuer_token(&client, "openid");
    let answer = world.userinfo(tokens.access()).ok();
    let id = world.id_claims(&client, tokens.id());
    assert_eq!(answer.body, json!({ "sub": id["sub"] }));
    assert_eq!(answer.headers[CACHE_CONTROL], "no-store");
}

#[test]
fn oap_13_userinfo_gives_the_pair_wise_subject_of_the_id_token() {
    let world = World::new();
    let client = world.client_with(|body| with(body, "subject_type", json!("pairwise")));
    let tokens = world.issuer_token(&client, "openid");
    let sub = world.userinfo(tokens.access()).ok().body["sub"].clone();
    assert_eq!(sub, world.id_claims(&client, tokens.id())["sub"]);
    assert_ne!(sub, json!(fixtures::user_id(2)));
}

#[test]
fn oap_13_a_token_without_openid_gives_insufficient_scope() {
    let world = World::new();
    let client = world.client();
    let tokens = world.issuer_token(&client, "email");
    let answer = world.userinfo(tokens.access());
    let expected = (403, INSUFFICIENT_SCOPE, "insufficient_scope");
    assert_eq!(answer.challenge(), expected);
}

#[test]
fn oap_13_a_token_for_a_resource_gives_invalid_token() {
    let world = World::new();
    // The resource has opaque tokens. The scopes of the token also have openid.
    let client = world.client();
    let opaque = json!({"token_format": "opaque"});
    let changed = client.admin.patch(&world, &client.resource_path, &opaque);
    assert_eq!(changed.status, 200);
    let tokens = world.tokens(&client, SCOPES);
    assert!(world.live(tokens.access()).is_some());
    let answer = world.userinfo(tokens.access());
    assert_eq!(answer.challenge(), (401, INVALID_TOKEN, "invalid_token"));
}

#[test]
fn oap_13_each_scope_adds_only_its_claims_and_no_claim_with_no_value() {
    let world = World::new();
    let client = world.client_with(with_profile);
    let store = &world.ports.store;
    let write = |n: u8, email: Option<&str>, verified: bool, name: Option<&str>| {
        let user = User {
            id: fixtures::user_id(n),
            email: email.map(Email::new),
            email_verified_at: verified.then(|| world.at(0)),
            name: name.map(str::to_owned),
        };
        now_or_never(store.create_user(&user, world.at(0)))
            .unwrap()
            .unwrap();
        user.id
    };
    let full = write(11, Some("Ada@example.com"), true, Some("Ada"));
    let image = "https://example.com/ada.png";
    now_or_never(store.set_user_image(full, image)).unwrap();
    let unverified = write(12, Some("bob@example.com"), false, None);
    let bare = write(13, None, false, None);
    let updated_at = world.at(0).unix_micros() / 1_000_000;

    let claims = |user: UserId, scope: &str| {
        let params = request(&client, scope).without("resource");
        let params = params.set("prompt", "consent");
        let code = world.visitor(user).code(&world, &params);
        let tokens = world.token(&client, &code_form(&code)).ok();
        let mut body = world.userinfo(tokens.access()).ok().body;
        let sub = body.as_object_mut().unwrap().remove("sub");
        assert_eq!(sub, Some(json!(user)));
        body
    };
    let profile = json!({"name": "Ada", "picture": image, "updated_at": updated_at});
    let email = json!({"email": "Ada@example.com", "email_verified": true});
    let both = json!({
        "name": "Ada", "picture": image, "updated_at": updated_at,
        "email": "Ada@example.com", "email_verified": true,
    });
    assert_eq!(claims(full, "openid"), json!({}));
    assert_eq!(claims(full, "openid profile"), profile);
    assert_eq!(claims(full, "openid email"), email);
    assert_eq!(claims(full, "openid profile email"), both);
    assert_eq!(
        claims(unverified, "openid profile email"),
        json!({"updated_at": updated_at, "email": "bob@example.com", "email_verified": false})
    );
    assert_eq!(
        claims(bare, "openid profile email"),
        json!({ "updated_at": updated_at })
    );
}

#[test]
fn oap_13_a_post_can_have_the_token_in_the_header_or_in_the_form() {
    let world = World::new();
    let client = world.client();
    let tokens = world.issuer_token(&client, "openid");
    let token = tokens.access();
    let header = format!("Bearer {token}");
    let post = |header: Option<&str>, form: Option<&Params>| {
        world.userinfo_with(&Method::POST, USERINFO, header, form)
    };
    let sub = world.userinfo(token).ok().body;
    let field = form(&[("access_token", token)]);
    assert_eq!(post(None, Some(&field)).ok().body, sub);
    assert_eq!(post(Some(&header), None).ok().body, sub);
    // RFC 6750, section 2: a client uses one method.
    let two = post(Some(&header), Some(&field));
    assert_eq!(two.error(), INVALID_REQUEST);
    let twice = field.clone().add("access_token", token);
    assert_eq!(post(None, Some(&twice)).error(), INVALID_REQUEST);
}

#[test]
fn oap_13_a_request_with_no_token_gets_the_challenge_with_no_code() {
    let world = World::new();
    let client = world.client();
    let tokens = world.issuer_token(&client, "openid");
    // The server never reads a token from the query.
    let query = format!("{USERINFO}?access_token={}", tokens.access());
    let empty = form(&[]);
    for (method, path, body) in [
        (Method::GET, USERINFO, None),
        (Method::GET, query.as_str(), None),
        (Method::POST, USERINFO, None),
        (Method::POST, query.as_str(), Some(&empty)),
    ] {
        let answer = world.userinfo_with(&method, path, None, body);
        assert_eq!(answer.challenge(), (401, NO_TOKEN, ""), "{method} {path}");
        assert_eq!(answer.headers[CACHE_CONTROL], "no-store");
    }
    // A token in the query is not a second method.
    let header = format!("Bearer {}", tokens.access());
    let answer = world.userinfo_with(&Method::GET, &query, Some(&header), None);
    assert_eq!(answer.status, 200);
}

#[test]
fn oap_13_each_different_credential_gives_invalid_token() {
    let world = World::new();
    let client = world.client();
    let tokens = world.issuer_token(&client, OFFLINE);
    let visitor = world.visitor(fixtures::user_id(2));
    let session = visitor.session.borrow().clone().unwrap();
    let script = Visitor::with_key(&world, fixtures::user_id(2));
    let key = script.key.borrow().clone().unwrap();
    let unknown = format!("pqa_{}", "A".repeat(43));
    let resource = world.token(&client, &credentials_form()).ok();
    for token in [
        session.as_str(),
        &key,
        tokens.refresh(),
        tokens.id(),
        resource.access(),
        &unknown,
        "pqa_a",
        "",
    ] {
        let answer = world.userinfo(token);
        assert_eq!(answer.challenge(), (401, INVALID_TOKEN, "invalid_token"));
    }
}

#[test]
fn oap_13_an_expired_token_gives_invalid_token_at_the_exact_limit() {
    let world = World::new();
    let client = world.client();
    let tokens = world.issuer_token(&client, "openid");
    world.advance(3599);
    assert_eq!(world.userinfo(tokens.access()).status, 200);
    world.advance(1);
    let answer = world.userinfo(tokens.access());
    assert_eq!(answer.challenge(), (401, INVALID_TOKEN, "invalid_token"));
}

#[test]
fn oap_13_userinfo_examines_the_account_the_session_and_the_grant_each_time() {
    type Change = fn(&World, &Tokens);
    let changes: [(&str, Change); 5] = [
        ("ban", |world, _| {
            world.ban_with_sessions(fixtures::user_id(2), 60);
        }),
        ("session", |world, tokens| {
            let grant = world.live(tokens.access()).unwrap().grant.unwrap();
            let end = world
                .ports
                .store
                .delete_session(grant.user_id, grant.session_id.unwrap());
            now_or_never(end).unwrap().unwrap();
        }),
        ("deletion", |world, _| {
            world.ports.store.soft_delete_user(fixtures::user_id(2));
        }),
        ("grant", |world, tokens| {
            let grant = world.live(tokens.access()).unwrap().grant.unwrap();
            let revoke = world.ports.store.revoke_grant(grant.id, world.at(0));
            assert_eq!(now_or_never(revoke), Some(Ok(true)));
        }),
        ("password", |world, _| {
            world.emit(&KernelEvent::PasswordChanged(fixtures::user_id(2)));
        }),
    ];
    for (name, change) in changes {
        let world = World::new();
        let client = world.client();
        let tokens = world.issuer_token(&client, "openid email");
        assert_eq!(world.userinfo(tokens.access()).status, 200, "{name}");
        change(&world, &tokens);
        let answer = world.userinfo(tokens.access());
        let refused = (401, INVALID_TOKEN, "invalid_token");
        assert_eq!(answer.challenge(), refused, "{name}");
    }
}

#[test]
fn oap_13_userinfo_uses_the_scopes_that_the_client_has_now() {
    let world = World::new();
    let client = world.client();
    let tokens = world.issuer_token(&client, "openid email offline_access");
    let answer = || world.userinfo(tokens.access());
    let scopes = |scopes: &[&str]| {
        let body = json!({ "scopes": scopes });
        assert_eq!(client.admin.patch(&world, &client.path, &body).status, 200);
    };
    assert!(answer().has("email"));
    scopes(&["openid", "offline_access"]);
    assert!(!answer().ok().has("email"));
    scopes(&["email", "offline_access"]);
    let missing = (403, INSUFFICIENT_SCOPE, "insufficient_scope");
    assert_eq!(answer().challenge(), missing);
    // A grant with no session operates only with offline_access (OAP-12).
    let refused = (401, INVALID_TOKEN, "invalid_token");
    scopes(&["openid", "email"]);
    assert_eq!(answer().challenge(), refused);
    scopes(&["project:read"]);
    assert_eq!(answer().challenge(), refused);
}
