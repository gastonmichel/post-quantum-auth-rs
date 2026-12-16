//! The client credentials grant (OAP-12).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use pqauth_core::store::TokenDigest;
use pqauth_oauth_provider::store::OAuthProviderStore as _;
use pqauth_testkit::{MemoryStore, now_or_never};
use pqauth_types::{OAuthClientId, Timestamp};
use serde_json::json;
use world::flow::API;
use world::tokens::*;
use world::{ISSUER, World, with};

#[test]
fn oap_12_a_client_gets_a_token_for_itself() {
    let world = World::new();
    let client = world.client();
    let tokens = world.token(&client, &credentials_form()).ok();
    assert_eq!(tokens.scope(), "project:read");
    assert!(!tokens.has("refresh_token") && !tokens.has("id_token"));
    let claims = world.access_claims(tokens.access(), API);
    let now = world.at(0).unix_micros() / 1_000_000;
    let expected = json!({
        "iss": ISSUER,
        "sub": client.id,
        "aud": API,
        "client_id": client.id,
        "scope": "project:read",
        "iat": now,
        "exp": now + 300,
        "jti": claims["jti"],
    });
    assert_eq!(claims, expected);
    assert!(claims["jti"].is_string());
}

#[test]
fn oap_12_a_pairwise_client_has_its_identifier_as_the_subject() {
    let world = World::new();
    let client = world.client_with(|body| with(body, "subject_type", json!("pairwise")));
    let tokens = world.token(&client, &credentials_form()).ok();
    assert_eq!(
        world.access_claims(tokens.access(), API)["sub"],
        client.id.as_str()
    );
}

#[test]
fn oap_12_an_opaque_token_of_a_client_has_no_grant() {
    let world = World::new();
    let client = world.client_with(|body| with(body, "token_format", json!("opaque")));
    let tokens = world.token(&client, &credentials_form()).ok();
    assert_eq!(tokens.body["expires_in"], 3600);
    let live = world.live(tokens.access()).unwrap();
    assert_eq!(live.grant, None);
    assert_eq!(live.scopes, ["project:read"]);
    assert_eq!(live.resource_id.unwrap().to_string(), client.resource);
    world.racing.fail_writes();
    let answer = world.token(&client, &credentials_form());
    assert_eq!(answer.error(), SERVER_ERROR);
}

/// Rotates the secret of the client `id` in the store, as a different request does.
fn rotate_secret(store: &MemoryStore, id: OAuthClientId) {
    let seen = now_or_never(store.find_client(id)).unwrap();
    let seen = seen.unwrap().unwrap();
    let at = Timestamp::from_unix_micros(seen.updated_at.unix_micros() + 1).unwrap();
    let secret = TokenDigest::from_bytes([7; 32]);
    let rotated = now_or_never(store.rotate_client_secret(&seen, &secret, at));
    assert_eq!(rotated, Some(Ok(true)));
}

#[test]
fn oap_12_a_secret_that_rotates_during_the_signature_gives_no_jwt() {
    let signer = FakeSigner::default();
    let world = signer.world();
    let client = world.client();
    let (store, id) = (world.ports.store.clone(), client.id.parse().unwrap());
    signer.at_next_signature(move || rotate_secret(&store, id));
    let answer = world.token(&client, &credentials_form());
    assert_eq!(answer.error(), INVALID_CLIENT);
}

#[test]
fn oap_12_a_resource_that_is_removed_during_the_signature_gives_no_jwt() {
    for form in [credentials_form(), credentials_form().set("resource", API)] {
        let signer = FakeSigner::default();
        let world = signer.world();
        let client = world.client();
        let store = world.ports.store.clone();
        let resource = client.resource.parse().unwrap();
        signer.at_next_signature(move || {
            let deleted = now_or_never(store.delete_resource(resource));
            assert_eq!(deleted, Some(Ok(true)));
        });
        assert_eq!(world.token(&client, &form).error(), INVALID_TARGET);
    }
}

#[test]
fn oap_12_without_a_resource_the_client_must_have_exactly_one() {
    let world = World::new();
    let client = world.client();
    let form = credentials_form();
    let (_, second) = client.admin.resource(&world, "https://second.example.com");
    let patch = |resources| {
        let body = json!({ "resources": resources });
        assert_eq!(client.admin.patch(&world, &client.path, &body).status, 200);
    };
    patch(json!([client.resource, second]));
    assert_eq!(world.token(&client, &form).error(), INVALID_TARGET);
    let tokens = world
        .token(&client, &form.clone().set("resource", API))
        .ok();
    world.access_claims(tokens.access(), API);
    patch(json!([]));
    assert_eq!(world.token(&client, &form).error(), INVALID_TARGET);
    for other in [
        API,
        "https://second.example.com",
        "https://none.example.com",
        ISSUER,
        "é",
    ] {
        let answer = world.token(&client, &form.clone().set("resource", other));
        assert_eq!(answer.error(), INVALID_TARGET, "{other}");
    }
}

#[test]
fn oap_12_each_scope_must_be_one_of_the_client_and_the_resource() {
    let world = World::new();
    let client = world.client();
    for scope in [
        // A scope of the provider.
        "openid",
        "email",
        "offline_access",
        "project:read email",
        // Only the resource has it.
        "project:write",
        // Only the client has it.
        "other",
        "unknown",
    ] {
        let answer = world.token(&client, &credentials_form().set("scope", scope));
        assert_eq!(answer.error(), INVALID_SCOPE, "{scope}");
    }
    let tokens = world.token(&client, &credentials_form().set("scope", "project:read"));
    assert_eq!(tokens.ok().scope(), "project:read");
    let body = json!({"scopes": ["email"]});
    assert_eq!(client.admin.patch(&world, &client.path, &body).status, 200);
    let answer = world.token(&client, &credentials_form());
    assert_eq!(answer.error(), INVALID_SCOPE);
}

#[test]
fn oap_12_a_client_without_the_grant_gets_unauthorized_client() {
    let world = World::new();
    let native = world.client_with(|body| {
        let body = with(body, "token_endpoint_auth_method", json!("none"));
        with(body, "grant_types", json!(["authorization_code"]))
    });
    let answer = world.token(&native, &credentials_form());
    assert_eq!(answer.error(), UNAUTHORIZED_CLIENT);
    let web = with(
        world::confidential(),
        "grant_types",
        json!(["authorization_code"]),
    );
    let (_, created) = native.admin.client(&world, &web);
    let id = created["client"]["client_id"].as_str().unwrap();
    let header = basic(id, created["client_secret"].as_str().unwrap());
    let answer = world.token_with(&credentials_form(), Some(&header));
    assert_eq!(answer.error(), UNAUTHORIZED_CLIENT);
}
