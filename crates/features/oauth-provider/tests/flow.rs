//! The full flow of a client with each endpoint of the provider (OAP-12, OAP-13).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use http::Method;
use pqauth_core::Caller;
use pqauth_oauth_provider::{OAuthTokenReference, OAuthUserInfoInput, OAuthUserInfoOutput};
use pqauth_testkit::fixtures;
use pqauth_types::Secret;
use serde_json::{Value, json};
use world::endpoints::*;
use world::flow::API;
use world::tokens::*;
use world::{World, with};

#[test]
fn oap_13_a_client_uses_each_endpoint_from_the_authorization_to_the_revocation() {
    for subject_type in ["public", "pairwise"] {
        let world = World::new();
        let client = world.client_with(|body| {
            let body = with(body, "subject_type", json!(subject_type));
            with_profile(body)
        });
        let user = world.user(2, &[]);
        let scope = "openid profile email offline_access";
        let params = request(&client, scope).without("resource");
        let code = world.visitor(user).code(&world, &params);
        let first = world.token(&client, &code_form(&code)).ok();
        let subject = world.id_claims(&client, first.id())["sub"].clone();
        assert_eq!(subject == json!(user), subject_type == "public");

        let see = |tokens: &Tokens| {
            let claims = world.userinfo(tokens.access()).ok().body;
            assert_eq!(claims["sub"], subject);
            assert_eq!(claims["email"], "user2@example.com");
            for token in [tokens.access(), tokens.refresh()] {
                let state = world.introspect(&client, token).ok().body;
                assert_eq!(state["active"], true);
                assert_eq!(state["sub"], subject);
            }
        };
        see(&first);
        world.advance(60);
        let second = world.refresh(&client, first.refresh()).ok();
        assert_eq!(world.id_claims(&client, second.id())["sub"], subject);
        see(&second);

        world.revoke(&client, second.refresh()).ok();
        let refused = (401, INVALID_TOKEN, "invalid_token");
        for tokens in [&first, &second] {
            assert_eq!(world.userinfo(tokens.access()).challenge(), refused);
            let again = world.refresh(&client, tokens.refresh());
            assert_eq!(again.error(), INVALID_GRANT);
            for token in [tokens.access(), tokens.refresh()] {
                let state = world.introspect(&client, token).ok().body;
                assert_eq!(state, json!({"active": false}));
            }
        }
        assert_eq!(world.revoke_events().len(), 1);
        assert_eq!(world.reuse_events().len(), 0);
    }
}

#[test]
fn pol_8_no_event_and_no_error_of_the_endpoints_has_a_token_or_a_secret() {
    let world = World::new();
    let client = world.client();
    let tokens = world.issuer_token(&client, OFFLINE);
    let resource = world
        .token(&client, &credentials_form().set("resource", API))
        .ok();
    let (access, refresh) = (tokens.access(), tokens.refresh());
    let header = format!("Bearer {access}");
    let field = form(&[("access_token", access)]);
    let wrong = basic(&client.id, "wrong-secret");
    let token = form(&[("token", access), ("client_secret", "wrong-field")]);
    let mut answers = vec![
        world.userinfo(&format!("{access}x")),
        world.userinfo(resource.access()),
        world.userinfo_with(&Method::POST, USERINFO, Some(&header), Some(&field)),
        world.userinfo_with(&Method::POST, INTROSPECT, Some(&wrong), Some(&token)),
        world.userinfo_with(&Method::POST, REVOKE, Some(&wrong), Some(&token)),
        world.userinfo_with(&Method::POST, REVOKE, None, Some(&token)),
        world.revoke(&client, resource.access()),
    ];
    for answer in &answers {
        assert_ne!(answer.status, 200, "{answer:?}");
    }
    answers.push(world.revoke(&client, refresh));
    answers.push(world.introspect(&client, refresh));
    answers.push(world.userinfo(access));
    let answers = answers.iter();
    let mut text: Vec<String> = answers
        .map(|answer| format!("{:?} {}", answer.headers, answer.body))
        .collect();
    for event in world.events.events() {
        let kind = serde_json::to_string(&event.kind).unwrap();
        text.push(format!("{event:?} {kind}"));
    }
    let text = text.join("\n");
    assert!(text.contains("oauth_grant_revoked"));
    for secret in [
        access,
        refresh,
        resource.access(),
        tokens.id(),
        &client.secret,
        &basic(&client.id, &client.secret)[6..],
        &wrong[6..],
        "wrong-secret",
        "wrong-field",
    ] {
        assert!(!text.contains(secret), "{secret}");
    }
}

#[test]
fn pol_8_the_debug_form_of_the_inputs_and_of_the_claims_shows_no_value() {
    let caller = Caller {
        access_token: Some(Secret::new(String::from("SECRET-1"))),
        ..Caller::default()
    };
    let userinfo: OAuthUserInfoInput =
        serde_json::from_value(json!({"access_token": "SECRET-2"})).unwrap();
    let reference: OAuthTokenReference = serde_json::from_value(json!({
        "token": "SECRET-3",
        "client_secret": "SECRET-4",
    }))
    .unwrap();
    let claims: OAuthUserInfoOutput = serde_json::from_value(json!({
        "sub": fixtures::user_id(2),
        "name": "SECRET-5",
        "email": "SECRET-6",
        "picture": "SECRET-7",
    }))
    .unwrap();
    let text = format!("{caller:?} {userinfo:?} {reference:?} {claims:?}");
    assert!(!text.contains("SECRET"), "{text}");
    let given: Value = serde_json::to_value(&claims).unwrap();
    assert_eq!(given["name"], "SECRET-5");
}
