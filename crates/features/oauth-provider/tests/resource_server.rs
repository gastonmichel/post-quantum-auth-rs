//! A resource server verifies the tokens of pqauth with the helper of `pqauth-jose` and with the
//! key set of `/v1/jwks` (OAP-15, OAP-9).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::sync::Arc;

use http::Request;
use pqauth_core::ports::{BoxFuture, Clock as _};
use pqauth_http::Buffered;
use pqauth_testkit::{fixtures, now_or_never};
use pqauth_tokens::jose::resource::{AccessClaims, RefusalCause, ResourceMetadata, ResourceServer};
use pqauth_tokens::jose::{JoseError, KeySet};
use pqauth_tokens::{Audience, AuthTokens as _, ClaimsError, ClaimsProvider, ClaimsRequest};
use serde_json::{Map, Value, json};
use world::flow::*;
use world::tokens::*;
use world::{ISSUER, World, with};

/// Fetches a document of pqauth, as an HTTP client does.
fn fetch(world: &World, path: &str) -> String {
    let request = Request::builder().uri(path).body(Buffered::empty());
    String::from_utf8(world.send_token(request.unwrap()).ok().text).unwrap()
}

fn keys(world: &World) -> KeySet {
    KeySet::from_json(&fetch(world, "/v1/jwks")).unwrap()
}

/// The resource server of the resource `identifier`.
fn server(world: &World, identifier: &str) -> ResourceServer {
    let metadata = ResourceMetadata::new(identifier, ISSUER, "API")
        .and_then(|metadata| metadata.scopes(["project:read", "project:write"]));
    let clock = Arc::new(world.ports.clock.clone());
    ResourceServer::new(metadata.unwrap(), keys(world), clock).unwrap()
}

/// Sends a token with the header of a client.
fn verify(
    server: &ResourceServer,
    token: &str,
    scopes: &[&str],
) -> Result<AccessClaims, (RefusalCause, u16)> {
    let result = server.verify(Some(&format!("Bearer {token}")), scopes);
    result.map_err(|refusal| (refusal.cause(), refusal.status()))
}

#[test]
fn oap_9_oap_15_the_helper_verifies_a_token_of_the_code_flow() {
    let world = World::new();
    let client = world.client();
    let signed_in_at = world.ports.clock.now().as_secs();
    let tokens = world.tokens(&client, OFFLINE);
    let server = server(&world, API);
    let claims = verify(&server, tokens.access(), &["project:read"]).unwrap();
    assert_eq!(claims.subject, fixtures::user_id(2).to_string());
    assert_eq!(claims.client_id, client.id);
    assert_eq!(claims.authenticated_at, Some(signed_in_at));
    let scopes = ["email", "offline_access", "openid", "project:read"];
    assert_eq!(claims.scopes, scopes);
    // The client does not have this scope of the resource.
    let refused = verify(&server, tokens.access(), &["project:write"]);
    assert_eq!(refused, Err((RefusalCause::InsufficientScope, 403)));
    // A token of a refresh also operates.
    let next = world.refresh(&client, tokens.refresh()).ok();
    assert_eq!(
        verify(&server, next.access(), &["project:read"]),
        Ok(claims)
    );
    // The clock skew is 10 seconds.
    world.advance(309);
    assert!(verify(&server, tokens.access(), &[]).is_ok());
    world.advance(1);
    let expected = Err((RefusalCause::InvalidToken(JoseError::Expired), 401));
    assert_eq!(verify(&server, tokens.access(), &[]), expected);
}

#[test]
fn oap_15_the_subject_of_a_client_credentials_token_is_the_client() {
    let world = World::new();
    let client = world.client();
    let token = world.token(&client, &credentials_form()).ok();
    let server = server(&world, API);
    let claims = verify(&server, token.access(), &["project:read"]).unwrap();
    assert_eq!(claims.subject, client.id);
    assert_eq!(claims.client_id, client.id);
    assert_eq!(claims.scopes, ["project:read"]);
    assert_eq!(claims.authenticated_at, None);
}

#[test]
fn oap_15_the_helper_gives_the_subject_of_a_pair_wise_client() {
    let world = World::new();
    let client = world.client_with(|body| with(body, "subject_type", json!("pairwise")));
    let tokens = world.tokens(&client, SCOPES);
    let claims = verify(&server(&world, API), tokens.access(), &[]).unwrap();
    assert_eq!(claims.subject, world.id_claims(&client, tokens.id())["sub"]);
    assert_ne!(claims.subject, fixtures::user_id(2).to_string());
}

#[test]
fn oap_15_the_helper_refuses_each_other_token_of_pqauth() {
    let world = World::new();
    let client = world.client();
    let tokens = world.tokens(&client, OFFLINE);
    let own = server(&world, API);
    let other = server(&world, "https://other.example.com");
    for (server, token, error) in [
        // An ID token and a refresh token of the same response.
        (&own, tokens.id(), JoseError::WrongType),
        (&own, tokens.refresh(), JoseError::Malformed),
        // A token for a different resource.
        (&other, tokens.access(), JoseError::WrongAudience),
    ] {
        let expected = Err((RefusalCause::InvalidToken(error), 401));
        assert_eq!(verify(server, token, &[]), expected);
    }
}

/// Claims of the application that make a token of a session similar to a token of the provider.
struct SameClaims;

impl ClaimsProvider for SameClaims {
    fn claims<'a>(
        &'a self,
        request: &'a ClaimsRequest<'a>,
    ) -> BoxFuture<'a, Result<Map<String, Value>, ClaimsError>> {
        let at = request.session.authenticated_at.unix_micros() / 1_000_000;
        let claims = json!({"client_id": "c", "scope": "project:read", "auth_time": at});
        let claims = claims.as_object().unwrap().clone();
        Box::pin(async move { Ok(claims) })
    }
}

#[test]
fn oap_15_the_helper_refuses_a_token_of_the_tokens_feature_for_the_same_audience() {
    for has_claims in [false, true] {
        let world = World::with(|parts| {
            parts.tokens.audiences = vec![Audience::new(API)];
            if has_claims {
                parts.tokens.claims = Some(Arc::new(SameClaims));
            }
        });
        let browser = world.session(world.user(2, &[]), false);
        let answer = browser.post(&world, "/v1/token", &json!({ "audience": API }));
        let token = answer.body["token"].as_str().unwrap();
        // The signature, the type, the issuer, the audience and the expiry are correct.
        let claims = world.access_claims(token, API);
        assert_eq!(claims.get("client_id").is_some(), has_claims);
        let expected = Err((RefusalCause::InvalidToken(JoseError::InvalidClaims), 401));
        assert_eq!(verify(&server(&world, API), token, &[]), expected);
    }
}

#[test]
fn oap_15_the_resource_server_uses_introspection_for_an_opaque_token() {
    let world = World::new();
    let client = world.client();
    let opaque = json!({"token_format": "opaque"});
    let changed = client.admin.patch(&world, &client.resource_path, &opaque);
    assert_eq!(changed.status, 200);
    let tokens = world.tokens(&client, SCOPES);
    let server = server(&world, API);
    let expected = Err((RefusalCause::InvalidToken(JoseError::Malformed), 401));
    assert_eq!(verify(&server, tokens.access(), &[]), expected);
    // The answer of the introspection gives the refusal.
    let reader = world.resource_server(&client.admin, &[&client.resource]);
    let active = |token: &str| world.introspect(&reader, token).ok().body["active"].clone();
    assert_eq!(active(tokens.access()), true);
    world.advance(3_600);
    assert_eq!(active(tokens.access()), false);
    let refusal = server
        .metadata()
        .refusal(RefusalCause::InactiveToken, &["project:read"]);
    assert_eq!(refusal.status(), 401);
    let expected = "Bearer error=\"invalid_token\", scope=\"project:read\", \
        resource_metadata=\"https://api.example.com/.well-known/oauth-protected-resource\"";
    assert_eq!(refusal.www_authenticate(), expected);
}

#[test]
fn oap_15_after_a_key_rotation_the_resource_server_fetches_the_key_set_again() {
    let world = World::new();
    let client = world.client();
    let old = world.token(&client, &credentials_form()).ok();
    let mut server = server(&world, API);
    now_or_never(world.auth.tokens().rotate_key())
        .unwrap()
        .unwrap();
    world.advance(301);
    let new = world.token(&client, &credentials_form()).ok();
    let unknown = Err((RefusalCause::UnknownKey, 401));
    assert_eq!(verify(&server, new.access(), &[]), unknown);
    server.set_keys(keys(&world));
    assert!(verify(&server, new.access(), &[]).is_ok());
    assert!(verify(&server, old.access(), &[]).is_ok());
}

#[test]
fn oap_9_oap_15_the_document_of_pqauth_and_of_the_helper_are_the_same() {
    let world = World::new();
    let client = world.client();
    let identifier = format!("{}/mcp", fixtures::BASE_URL);
    let (path, _) = client.admin.resource(&world, &identifier);
    let scopes = ["project:write", "project:read", "project:write"];
    let change = json!({ "scopes": scopes });
    assert_eq!(client.admin.patch(&world, &path, &change).status, 200);
    let server = server(&world, &identifier);
    let metadata = server.metadata();
    assert_eq!(fetch(&world, metadata.path()), metadata.to_json());
    // The two documents are equal also for a list with a duplicate and a different sequence.
    let same = ResourceMetadata::new(&identifier, ISSUER, "API").and_then(|m| m.scopes(scopes));
    assert_eq!(fetch(&world, metadata.path()), same.unwrap().to_json());
    // A client finds the document from the challenge.
    let refusal = server.verify(None, &[]).unwrap_err();
    let challenge = refusal.www_authenticate();
    let url = challenge
        .strip_prefix("Bearer resource_metadata=\"")
        .unwrap();
    let path = url
        .strip_suffix('"')
        .unwrap()
        .strip_prefix(fixtures::BASE_URL);
    let document: Value = serde_json::from_str(&fetch(&world, path.unwrap())).unwrap();
    assert_eq!(document["resource"], identifier);
    assert_eq!(document["authorization_servers"], json!([ISSUER]));
}
