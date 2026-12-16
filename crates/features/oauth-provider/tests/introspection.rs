//! `POST /oauth2/introspect` (OAP-13, RFC 7662).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use http::header::CACHE_CONTROL;
use pqauth_core::session::SessionStore as _;
use pqauth_oauth_provider::store::OAuthProviderStore as _;
use pqauth_testkit::{fixtures, now_or_never};
use serde_json::json;
use world::endpoints::INTROSPECT;
use world::flow::{API, Client};
use world::tokens::*;
use world::{ISSUER, World};

#[test]
fn oap_13_a_client_sees_its_own_opaque_token() {
    let world = World::new();
    let client = world.client();
    let tokens = world.issuer_token(&client, "openid email");
    let issued_at = world.at(0).unix_micros() / 1_000_000;
    world.advance(60);
    let answer = world.introspect(&client, tokens.access()).ok();
    let expected = json!({
        "active": true,
        "scope": "email openid",
        "client_id": client.id,
        "token_type": "Bearer",
        "sub": fixtures::user_id(2),
        "aud": ISSUER,
        "iss": ISSUER,
        "iat": issued_at,
        "exp": issued_at + 3600,
    });
    assert_eq!(answer.body, expected);
    assert_eq!(answer.headers[CACHE_CONTROL], "no-store");
}

/// The answer for each token that does not operate or that the client cannot see.
fn assert_inactive(answer: &Tokens, name: &str) {
    assert_eq!(answer.status, 200, "{name}: {answer:?}");
    assert_eq!(answer.text, br#"{"active":false}"#, "{name}: {answer:?}");
}

/// Makes the tokens for the resource [`API`] opaque.
fn set_opaque(world: &World, client: &Client) {
    let opaque = json!({"token_format": "opaque"});
    let changed = client.admin.patch(world, &client.resource_path, &opaque);
    assert_eq!(changed.status, 200);
}

#[test]
fn oap_13_a_resource_server_sees_only_the_tokens_for_its_resources() {
    let world = World::new();
    let client = world.client();
    set_opaque(&world, &client);
    let (_, other) = client.admin.resource(&world, "https://other.example.com");
    let server = world.resource_server(&client.admin, &[&client.resource]);
    let different = world.resource_server(&client.admin, &[&other]);
    let tokens = world.tokens(&client, OFFLINE);
    let own = world.introspect(&client, tokens.access()).ok();
    assert_eq!(own.body["active"], true);
    assert_eq!(own.body["aud"], API);
    let seen = world.introspect(&server, tokens.access()).ok();
    assert_eq!(seen.body, own.body);
    assert_inactive(&world.introspect(&different, tokens.access()), "other");
    // A token for the issuer is not for a resource server.
    let at_issuer = refresh_form(tokens.refresh()).set("resource", ISSUER);
    let at_issuer = world.token(&client, &at_issuer).ok();
    let own = world.introspect(&client, at_issuer.access()).ok();
    assert_eq!(own.body["aud"], ISSUER);
    assert_inactive(&world.introspect(&server, at_issuer.access()), "issuer");
}

#[test]
fn oap_13_only_a_confidential_client_can_use_introspection() {
    let world = World::new();
    let client = world.client_with(|mut body| {
        body["token_endpoint_auth_method"] = json!("none");
        body["grant_types"] = json!(["authorization_code", "refresh_token"]);
        body
    });
    let tokens = world.issuer_token(&client, "openid");
    let answer = world.introspect(&client, tokens.access());
    assert_eq!(answer.error(), INVALID_CLIENT);
    let answer = world.post_as(&client, INTROSPECT, &form(&[]));
    assert_eq!(answer.error(), INVALID_CLIENT);
}

#[test]
fn oap_13_a_refresh_token_is_active_only_for_its_own_client() {
    let world = World::new();
    let client = world.client();
    let server = world.resource_server(&client.admin, &[&client.resource]);
    let tokens = world.tokens(&client, OFFLINE);
    let issued_at = world.at(0).unix_micros() / 1_000_000;
    world.advance(5);
    let answer = world.introspect(&client, tokens.refresh()).ok();
    let expected = json!({
        "active": true,
        "scope": "email offline_access openid project:read",
        "client_id": client.id,
        "sub": fixtures::user_id(2),
        "iss": ISSUER,
        "iat": issued_at,
        "exp": issued_at + 30 * 86_400,
    });
    assert_eq!(answer.body, expected);
    assert_inactive(&world.introspect(&server, tokens.refresh()), "server");
}

#[test]
fn oap_13_a_used_refresh_token_is_not_active() {
    let world = World::new();
    let client = world.client();
    let first = world.tokens(&client, OFFLINE);
    let second = world.refresh(&client, first.refresh()).ok();
    // Introspection never starts a revocation, also after the grace window.
    for _ in 0..3 {
        assert_inactive(&world.introspect(&client, first.refresh()), "used");
        world.advance(20);
    }
    assert!(!world.is_revoked(first.refresh()));
    assert!(world.reuse_events().is_empty());
    let answer = world.introspect(&client, second.refresh()).ok();
    assert_eq!(answer.body["active"], true);
    world.refresh(&client, second.refresh()).ok();
}

#[test]
fn oap_13_a_token_of_a_stopped_account_session_or_grant_is_not_active() {
    type Change = fn(&World, &Client, &Tokens);
    let changes: [(&str, Change); 6] = [
        ("ban", |world, _, _| {
            world.ban_with_sessions(fixtures::user_id(2), 60);
        }),
        ("session", |world, _, tokens| {
            let grant = world.live(tokens.access()).unwrap().grant.unwrap();
            let session = grant.session_id.unwrap();
            let end = world.ports.store.delete_session(grant.user_id, session);
            now_or_never(end).unwrap().unwrap();
        }),
        ("deletion", |world, _, _| {
            world.ports.store.soft_delete_user(fixtures::user_id(2));
        }),
        ("grant", |world, _, tokens| {
            let grant = world.live(tokens.access()).unwrap().grant.unwrap();
            let revoke = world.ports.store.revoke_grant(grant.id, world.at(0));
            assert_eq!(now_or_never(revoke), Some(Ok(true)));
        }),
        ("resource", |world, client, _| {
            let body = json!({"resources": []});
            let changed = client.admin.patch(world, &client.path, &body);
            assert_eq!(changed.status, 200);
        }),
        ("scopes", |world, client, _| {
            let body = json!({"scopes": ["other"]});
            let changed = client.admin.patch(world, &client.path, &body);
            assert_eq!(changed.status, 200);
        }),
    ];
    for (name, change) in changes {
        let world = World::new();
        let client = world.client();
        set_opaque(&world, &client);
        let tokens = world.tokens(&client, SCOPES);
        for token in [tokens.access(), tokens.refresh()] {
            assert_eq!(world.introspect(&client, token).body["active"], true);
        }
        change(&world, &client, &tokens);
        for token in [tokens.access(), tokens.refresh()] {
            assert_inactive(&world.introspect(&client, token), name);
        }
    }
}

#[test]
fn oap_13_an_opaque_token_is_not_active_at_its_exact_limit() {
    let world = World::new();
    let client = world.client();
    let tokens = world.issuer_token(&client, "openid offline_access");
    world.advance(3599);
    let answer = world.introspect(&client, tokens.access());
    assert_eq!(answer.body["active"], true);
    world.advance(1);
    assert_inactive(&world.introspect(&client, tokens.access()), "access");
    world.advance(30 * 86_400 - 3601);
    let answer = world.introspect(&client, tokens.refresh());
    assert_eq!(answer.body["active"], true);
    world.advance(1);
    assert_inactive(&world.introspect(&client, tokens.refresh()), "refresh");
}

#[test]
fn oap_13_a_client_credentials_token_has_the_client_as_the_subject() {
    let world = World::new();
    let client = world.client();
    set_opaque(&world, &client);
    let tokens = world.token(&client, &credentials_form()).ok();
    let body = world.introspect(&client, tokens.access()).ok().body;
    assert_eq!(body["sub"], json!(client.id));
    assert_eq!(body["client_id"], json!(client.id));
    assert_eq!(body["aud"], API);
    let answer = world.userinfo(tokens.access());
    assert_eq!(answer.error(), (401, "invalid_token"));
}

#[test]
fn oap_13_the_server_ignores_the_token_type_hint() {
    let world = World::new();
    let client = world.client();
    let tokens = world.issuer_token(&client, OFFLINE);
    for hint in ["access_token", "refresh_token", "unknown"] {
        for token in [tokens.access(), tokens.refresh()] {
            let params = form(&[("token", token), ("token_type_hint", hint)]);
            let answer = world.post_as(&client, INTROSPECT, &params);
            assert_eq!(answer.body["active"], true, "{hint}");
        }
    }
}

#[test]
fn oap_13_introspection_must_have_one_token() {
    let world = World::new();
    let client = world.client();
    for params in [form(&[]), form(&[("token", "a"), ("token", "b")])] {
        let answer = world.post_as(&client, INTROSPECT, &params);
        assert_eq!(answer.error(), INVALID_REQUEST);
    }
}
