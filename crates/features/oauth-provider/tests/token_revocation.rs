//! `POST /oauth2/revoke` (OAP-13, RFC 7009).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use http::Method;
use http::header::{CACHE_CONTROL, WWW_AUTHENTICATE};
use pqauth_oauth_provider::store::OAuthProviderStore as _;
use pqauth_testkit::{fixtures, now_or_never};
use serde_json::json;
use world::World;
use world::endpoints::REVOKE;
use world::flow::Params;
use world::tokens::*;

/// The answer of each revocation that is not an error.
fn assert_done(answer: &Tokens) {
    assert_eq!(answer.status, 200, "{answer:?}");
    assert_eq!(answer.body, json!({}));
    assert_eq!(answer.headers[CACHE_CONTROL], "no-store");
}

#[test]
fn oap_13_an_opaque_access_token_stops_alone() {
    let world = World::new();
    let client = world.client();
    let first = world.issuer_token(&client, OFFLINE);
    let second = world.refresh(&client, first.refresh()).ok();
    assert_done(&world.revoke(&client, first.access()));
    assert!(world.live(first.access()).is_none());
    assert_eq!(world.userinfo(first.access()).status, 401);
    assert_eq!(world.userinfo(second.access()).status, 200);
    assert_eq!(world.revoke_events().len(), 0);
    world.refresh(&client, second.refresh()).ok();
}

#[test]
fn oap_13_a_refresh_token_stops_its_grant_and_gives_one_event() {
    let world = World::new();
    let client = world.client();
    let first = world.issuer_token(&client, OFFLINE);
    let second = world.refresh(&client, first.refresh()).ok();
    let (_, grant) = world.stored(second.refresh()).unwrap();
    for _ in 0..2 {
        assert_done(&world.revoke(&client, second.refresh()));
    }
    assert!(world.is_revoked(second.refresh()));
    assert_eq!(world.userinfo(first.access()).status, 401);
    assert_eq!(world.userinfo(second.access()).status, 401);
    let again = world.refresh(&client, second.refresh());
    assert_eq!(again.error(), INVALID_GRANT);
    let events = world.revoke_events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].subject, Some(fixtures::user_id(2).into()));
    assert_eq!(
        serde_json::to_value(&events[0].kind).unwrap(),
        json!({"oauth_grant_revoked": {"client_id": client.id, "grant_id": grant.id}})
    );
}

#[test]
fn oap_13_a_jwt_gives_unsupported_token_type() {
    let world = World::new();
    let client = world.client();
    let tokens = world.tokens(&client, SCOPES);
    let refused = (400, "unsupported_token_type");
    let answer = world.revoke(&client, tokens.access());
    assert_eq!(answer.error(), refused);
    // The server does not verify the token, because it cannot revoke any JWT.
    assert_eq!(world.revoke(&client, tokens.id()).error(), refused);
    let body = world.introspect(&client, tokens.access()).body;
    assert_eq!(body["active"], true);
    assert!(!world.is_revoked(tokens.refresh()));
}

#[test]
fn oap_13_a_text_without_the_form_of_a_signed_jwt_is_an_unknown_token() {
    let world = World::new();
    let client = world.client();
    // The header is `{"alg":"none"}`.
    let header = "eyJhbGciOiJub25lIn0";
    for end in ["..", ".e30.", "..AA", ".%.AA", ".e30.%", ".e30.AA.AA"] {
        let answer = world.revoke(&client, &format!("{header}{end}"));
        assert_eq!(answer.status, 200, "{end}: {answer:?}");
        assert_done(&answer);
    }
    let answer = world.revoke(&client, &format!("{header}.e30.AA"));
    assert_eq!(answer.error(), (400, "unsupported_token_type"));
}

#[test]
fn oap_13_a_used_and_an_expired_refresh_token_also_stop_the_grant() {
    for seconds in [0, 60, 31 * 86_400] {
        let world = World::new();
        let client = world.client();
        let first = world.issuer_token(&client, OFFLINE);
        let second = world.refresh(&client, first.refresh()).ok();
        world.advance(seconds);
        assert_done(&world.revoke(&client, first.refresh()));
        assert!(world.is_revoked(second.refresh()), "{seconds}");
        assert_eq!(world.revoke_events().len(), 1);
        assert_eq!(world.reuse_events().len(), 0);
    }
}

#[test]
fn oap_13_an_unknown_token_and_a_token_of_a_different_client_change_nothing() {
    let world = World::new();
    let client = world.client();
    let other = world.resource_server(&client.admin, &[&client.resource]);
    let tokens = world.issuer_token(&client, OFFLINE);
    for token in [tokens.access(), tokens.refresh()] {
        assert_done(&world.revoke(&other, token));
    }
    for token in [
        &format!("pqa_{}", "A".repeat(43)),
        &format!("pqr_{}", "A".repeat(43)),
        "pqa_",
        "a",
        "..",
        "a.b.c",
        "\u{0}",
    ] {
        assert_done(&world.revoke(&client, token));
    }
    assert_eq!(world.revoke_events().len(), 0);
    assert_eq!(world.userinfo(tokens.access()).status, 200);
    world.refresh(&client, tokens.refresh()).ok();
}

#[test]
fn oap_13_the_client_authenticates_as_at_the_token_endpoint() {
    let world = World::new();
    let client = world.client();
    let tokens = world.issuer_token(&client, OFFLINE);
    let params = form(&[("token", tokens.refresh())]);
    let send = |params: &Params, header: Option<&str>| {
        world.userinfo_with(&Method::POST, REVOKE, header, Some(params))
    };
    assert_eq!(send(&params, None).error(), INVALID_CLIENT);
    let wrong = basic(&client.id, &format!("pqo_{}", "A".repeat(43)));
    let answer = send(&params, Some(&wrong));
    assert_eq!(answer.error(), INVALID_CLIENT);
    assert_eq!(answer.headers[WWW_AUTHENTICATE], "Basic realm=\"pqauth\"");
    let name_only = params.clone().set("client_id", &client.id);
    assert_eq!(send(&name_only, None).error(), INVALID_CLIENT);
    assert!(!world.is_revoked(tokens.refresh()));
    let answer = world.post_as(&client, REVOKE, &form(&[]));
    assert_eq!(answer.error(), INVALID_REQUEST);
}

#[test]
fn oap_13_a_public_client_can_revoke_its_tokens() {
    let world = World::new();
    let client = world.client_with(|mut body| {
        body["token_endpoint_auth_method"] = json!("none");
        body["grant_types"] = json!(["authorization_code", "refresh_token"]);
        body
    });
    let tokens = world.issuer_token(&client, OFFLINE);
    assert_done(&world.revoke(&client, tokens.access()));
    assert!(world.live(tokens.access()).is_none());
    assert_done(&world.revoke(&client, tokens.refresh()));
    assert!(world.is_revoked(tokens.refresh()));
}

#[test]
fn oap_13_two_revocations_at_the_same_time_give_one_event() {
    let world = World::new();
    let client = world.client();
    let tokens = world.issuer_token(&client, OFFLINE);
    let (_, grant) = world.stored(tokens.refresh()).unwrap();
    // A different request revokes the grant after the read of this one, and it has the event.
    let at = world.at(0);
    world.racing.before_write(move |store| {
        let revoked = now_or_never(store.revoke_grant(grant.id, at));
        assert_eq!(revoked, Some(Ok(true)));
    });
    assert_done(&world.revoke(&client, tokens.refresh()));
    assert_eq!(world.revoke_events().len(), 0);
}

#[test]
fn oap_13_a_failure_of_the_store_is_not_a_success() {
    let world = World::new();
    let client = world.client();
    let tokens = world.issuer_token(&client, OFFLINE);
    world.racing.fail_writes();
    for token in [tokens.access(), tokens.refresh()] {
        let answer = world.revoke(&client, token);
        assert_eq!(answer.error(), SERVER_ERROR);
    }
    assert_eq!(world.revoke_events().len(), 0);
}
