//! `POST /oauth2/introspect` (OAP-13, RFC 7662).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::sync::Arc;

use http::header::CACHE_CONTROL;
use pqauth_codec::base64url;
use pqauth_core::contracts::KernelEvent;
use pqauth_core::ports::BoxFuture;
use pqauth_core::session::SessionStore as _;
use pqauth_oauth_provider::store::OAuthProviderStore as _;
use pqauth_testkit::{fixtures, now_or_never};
use pqauth_tokens::{Audience, ClaimsError, ClaimsProvider, ClaimsRequest};
use serde_json::{Map, Value, json};
use world::endpoints::INTROSPECT;
use world::flow::{API, Client};
use world::tokens::*;
use world::{ISSUER, World, with};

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

/// Removes the client credentials grant of `client`. The client keeps the code grant.
fn set_only_code_grant(world: &World, client: &Client) {
    let body = json!({
        "grant_types": ["authorization_code"],
        "redirect_uris": ["https://app.example.com/callback"],
    });
    let changed = client.admin.patch(world, &client.path, &body);
    assert_eq!(changed.status, 200, "{changed:?}");
}

#[test]
fn oap_13_a_client_without_client_credentials_sees_only_its_own_opaque_tokens() {
    let world = World::new();
    let client = world.client();
    set_opaque(&world, &client);
    let other = world.resource_server(&client.admin, &[&client.resource]);
    let tokens = world.tokens(&client, SCOPES);
    for reader in [&client, &other] {
        set_only_code_grant(&world, reader);
    }
    let own = world.introspect(&client, tokens.access()).ok();
    assert_eq!(own.body["active"], true);
    assert_inactive(&world.introspect(&other, tokens.access()), "other");
}

#[test]
fn oap_13_a_client_without_client_credentials_sees_only_its_own_jwts() {
    let world = World::new();
    let client = world.client();
    let other = world.resource_server(&client.admin, &[&client.resource]);
    let tokens = world.tokens(&client, SCOPES);
    for reader in [&client, &other] {
        set_only_code_grant(&world, reader);
    }
    let own = world.introspect(&client, tokens.access()).ok();
    assert_eq!(own.body["active"], true);
    assert_inactive(&world.introspect(&other, tokens.access()), "other");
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
    assert_eq!(world.reuse_events().len(), 0);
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

/// The next use of a refresh token is a refresh, and that refresh examines the consent policy.
/// The next use of an access token does not examine it.
#[test]
fn oap_13_only_a_refresh_token_stops_after_a_change_of_the_consent_policy() {
    let world = World::new();
    let client = world.client_with(|body| with(body, "consent_policy", json!("first_party")));
    set_opaque(&world, &client);
    let code = {
        let visitor = world.visitor(world.user(2, &[]));
        let id = visitor.start(&world, &request(&client, SCOPES));
        visitor.resume(&world, &id).code_of_redirect()
    };
    let tokens = world.token(&client, &code_form(&code)).ok();
    let answer = world.introspect(&client, tokens.refresh());
    assert_eq!(answer.body["active"], true);
    let body = json!({"consent_policy": "required"});
    assert_eq!(client.admin.patch(&world, &client.path, &body).status, 200);
    assert_inactive(&world.introspect(&client, tokens.refresh()), "refresh");
    let answer = world.introspect(&client, tokens.access());
    assert_eq!(answer.body["active"], true);
    let answer = world.refresh(&client, tokens.refresh());
    assert_eq!(answer.error(), INVALID_GRANT);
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

#[test]
fn oap_13_a_jwt_of_the_provider_is_active_until_it_expires() {
    let world = World::new();
    let client = world.client();
    let (_, other) = client.admin.resource(&world, "https://other.example.com");
    let server = world.resource_server(&client.admin, &[&client.resource]);
    let different = world.resource_server(&client.admin, &[&other]);
    let tokens = world.tokens(&client, SCOPES);
    let machine = world.token(&client, &credentials_form()).ok();
    for (tokens, scope, sub) in [
        (
            &tokens,
            "email openid project:read",
            json!(fixtures::user_id(2)),
        ),
        (&machine, "project:read", json!(client.id)),
    ] {
        let claims = world.access_claims(tokens.access(), API);
        let expected = json!({
            "active": true,
            "scope": scope,
            "client_id": client.id,
            "token_type": "Bearer",
            "sub": sub,
            "aud": API,
            "iss": ISSUER,
            "iat": claims["iat"],
            "exp": claims["exp"],
        });
        for reader in [&client, &server] {
            let answer = world.introspect(reader, tokens.access()).ok();
            assert_eq!(answer.body, expected);
        }
        assert_inactive(&world.introspect(&different, tokens.access()), "other");
    }
    // pqauth cannot revoke a JWT (OAP-2).
    world.emit(&KernelEvent::PasswordChanged(fixtures::user_id(2)));
    world.advance(299);
    let answer = world.introspect(&server, tokens.access());
    assert_eq!(answer.body["active"], true);
    world.advance(1);
    assert_inactive(&world.introspect(&server, tokens.access()), "expired");
}

/// Claims of the application that make a token of a session similar to a token of the provider.
struct SameClaims;

impl ClaimsProvider for SameClaims {
    fn claims<'a>(
        &'a self,
        request: &'a ClaimsRequest<'a>,
    ) -> BoxFuture<'a, Result<Map<String, Value>, ClaimsError>> {
        let at = request.session.authenticated_at.unix_micros() / 1_000_000;
        let claims = json!({
            "client_id": request.user.name,
            "scope": "project:read",
            "auth_time": at,
        });
        let claims = claims.as_object().unwrap().clone();
        Box::pin(async move { Ok(claims) })
    }
}

#[test]
fn oap_13_a_jwt_of_the_tokens_feature_is_not_active() {
    for has_claims in [false, true] {
        let world = World::with(|parts| {
            parts.tokens.audiences = vec![Audience::new(API)];
            if has_claims {
                parts.tokens.claims = Some(Arc::new(SameClaims));
            }
        });
        let client = world.client();
        let user = world.user(2, &[]);
        let name = json!({ "name": client.id });
        let path = format!("/v1/admin/users/{user}");
        assert_eq!(client.admin.patch(&world, &path, &name).status, 204);
        let browser = world.session(user, false);
        let body = json!({ "audience": API });
        let answer = browser.post(&world, "/v1/token", &body);
        let token = answer.body["token"].as_str().unwrap();
        // The token is correct for the resource, and it has the same type and issuer.
        let claims = world.access_claims(token, API);
        assert_eq!(claims.get("client_id").is_some(), has_claims);
        assert!(claims.get("sid").is_some());
        assert_inactive(&world.introspect(&client, token), "session");
    }
}

#[test]
fn oap_13_each_other_text_is_not_active() {
    let world = World::new();
    let client = world.client();
    let tokens = world.tokens(&client, SCOPES);
    let token = tokens.access();
    let signature = token.rfind('.').unwrap() + 1;
    let changed = |at: usize| {
        let new = if token.as_bytes()[at] == b'A' {
            "B"
        } else {
            "A"
        };
        format!("{}{new}{}", &token[..at], &token[at + 1..])
    };
    let payload = token.find('.').unwrap() + 1;
    let (first, last) = token.split_at(signature);
    let long = "a".repeat(5_000);
    let aud = |aud: &str| {
        let payload = json!({ "aud": aud }).to_string();
        format!("a.{}.a", base64url::encode(payload.as_bytes()))
    };
    for text in [
        tokens.id(),
        &changed(signature),
        &changed(payload + 40),
        first,
        last,
        &token[1..],
        &format!("{token}.a"),
        &format!("pqa_{}", "A".repeat(43)),
        &format!("pqr_{}", "A".repeat(43)),
        "pqa_",
        "pqr_",
        "a",
        "..",
        " ",
        "\u{0}",
        &long,
        &aud(API),
        &aud("https://unknown.example.com"),
        &aud("\u{0}"),
        &aud(&long),
    ] {
        assert_inactive(&world.introspect(&client, text), text);
    }
    assert_eq!(world.introspect(&client, token).body["active"], true);
}

#[test]
fn oap_13_a_jwt_for_a_resource_that_is_gone_is_not_active() {
    let world = World::new();
    let client = world.client();
    let tokens = world.tokens(&client, SCOPES);
    let deleted = client.admin.delete(&world, &client.resource_path);
    assert_eq!(deleted.status, 204);
    assert_inactive(&world.introspect(&client, tokens.access()), "resource");
}
