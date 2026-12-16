//! The refresh grant: the rotation, the grace window, the lives and the scopes (OAP-2, OAP-12).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;

use pqauth_core::events::Outcome;
use pqauth_core::session::SessionStore as _;
use pqauth_oauth_provider::OAuthProviderConfig;
use pqauth_oauth_provider::store::OAuthProviderStore as _;
use pqauth_testkit::{fixtures, now_or_never};
use pqauth_types::{Secret, Timestamp, UserId};
use serde_json::json;
use world::flow::{API, Client};
use world::tokens::*;
use world::{ISSUER, World, with};

const DAY: u64 = 86_400;

fn user() -> UserId {
    fixtures::user_id(2)
}

/// A world with a client and the tokens of the user 2.
fn start(scope: &str) -> (World, Client, Tokens) {
    let world = World::new();
    let client = world.client();
    let tokens = world.tokens(&client, scope);
    (world, client, tokens)
}

/// Writes the end of the session of the user 2.
fn end_sessions(world: &World) {
    let ended = now_or_never(world.ports.store.delete_sessions(user(), None));
    assert_eq!(ended.unwrap().unwrap().len(), 1);
}

// The rotation

#[test]
fn oap_2_each_use_gives_a_new_refresh_token_and_a_new_access_token() {
    let (world, client, first) = start(SCOPES);
    world.advance(100);
    let second = world.refresh(&client, first.refresh()).ok();
    assert_ne!(first.refresh(), second.refresh());
    assert_ne!(first.access(), second.access());
    assert!(second.refresh().starts_with("pqr_"));
    assert_eq!(second.scope(), first.scope());
    let claims = world.access_claims(second.access(), API);
    let now = world.at(0).unix_micros() / 1_000_000;
    assert_eq!(claims["sub"], user().to_string());
    assert_eq!(
        (&claims["iat"], &claims["auth_time"]),
        (&json!(now), &json!(now - 100))
    );
    world.advance(100);
    world.refresh(&client, second.refresh()).ok();
}

#[test]
fn oap_12_an_id_token_after_a_refresh_has_no_nonce_and_no_method() {
    let (world, client, first) = start(SCOPES);
    let before = world.id_claims(&client, first.id());
    world.advance(100);
    let second = world.refresh(&client, first.refresh()).ok();
    let after = world.id_claims(&client, second.id());
    for name in ["nonce", "amr", "acr"] {
        assert!(
            before.get(name).is_some() && after.get(name).is_none(),
            "{name}"
        );
    }
    for name in ["iss", "sub", "aud", "auth_time", "sid"] {
        assert_eq!(before[name], after[name], "{name}");
    }
    assert_eq!(
        after["iat"].as_i64().unwrap() - before["iat"].as_i64().unwrap(),
        100
    );
    assert_eq!(after.as_object().unwrap().len(), 7);
}

#[test]
fn oap_12_a_refresh_token_of_a_different_client_changes_nothing() {
    let (world, client, tokens) = start(SCOPES);
    let (_, other) = client.admin.client(&world, &world::confidential());
    let id = other["client"]["client_id"].as_str().unwrap();
    let header = basic(id, other["client_secret"].as_str().unwrap());
    let form = refresh_form(tokens.refresh());
    assert_eq!(
        world.token_with(&form, Some(&header)).error(),
        INVALID_GRANT
    );
    world.refresh(&client, tokens.refresh()).ok();
    // Also a token that the correct client used.
    world.advance(60);
    assert_eq!(
        world.token_with(&form, Some(&header)).error(),
        INVALID_GRANT
    );
    assert!(!world.is_revoked(tokens.refresh()));
    assert_eq!(world.reuse_events().len(), 0);
}

#[test]
fn oap_12_an_unknown_refresh_token_gives_invalid_grant() {
    let (world, client, tokens) = start(SCOPES);
    for token in [
        "x",
        "pqr_x",
        tokens.access(),
        &tokens.refresh().replace("pqr_", "pqa_"),
    ] {
        assert_eq!(world.refresh(&client, token).error(), INVALID_GRANT);
    }
    let unknown = "pqr_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    assert_eq!(world.refresh(&client, unknown).error(), INVALID_GRANT);
}

// The grace window

#[test]
fn oap_2_a_repeated_request_gets_the_same_successor_and_a_new_access_token() {
    let (world, client, first) = start(SCOPES);
    let second = world.refresh(&client, first.refresh()).ok();
    world.ports.clock.advance(Duration::from_micros(9_999_999));
    let repeated = world.refresh(&client, first.refresh()).ok();
    assert_eq!(repeated.refresh(), second.refresh());
    assert_ne!(repeated.access(), second.access());
    assert_eq!(world.reuse_events().len(), 0);
    world.refresh(&client, second.refresh()).ok();
}

/// Makes sure that the last use of `token` revoked the grant, with one event.
fn assert_reuse(world: &World, client: &Client, token: &str, successor: &str) {
    assert_eq!(world.refresh(client, token).error(), INVALID_GRANT);
    assert!(world.is_revoked(successor));
    let grant = world.stored(successor).unwrap().1;
    let events = world.reuse_events();
    assert_eq!(events.len(), 1);
    let kind = serde_json::to_value(&events[0].kind).unwrap();
    let expected = json!({"client_id": client.id, "grant_id": grant.id});
    assert_eq!(kind["refresh_token_reused"], expected);
    assert_eq!(events[0].outcome, Outcome::Failure);
    assert_eq!(events[0].subject, Some(user().into()));
    assert_eq!(world.refresh(client, successor).error(), INVALID_GRANT);
    // A revoked grant gives no second event.
    assert_eq!(world.refresh(client, token).error(), INVALID_GRANT);
    assert_eq!(world.reuse_events().len(), 1);
}

#[test]
fn oap_12_a_second_repeated_request_revokes_the_grant() {
    let (world, client, first) = start(OFFLINE);
    let second = world.refresh(&client, first.refresh()).ok();
    world.refresh(&client, first.refresh()).ok();
    assert_reuse(&world, &client, first.refresh(), second.refresh());
}

/// Two requests can find the reuse at the same time. Only the one that revokes the grant emits the
/// event.
#[test]
fn plt_2_a_grant_gives_the_event_of_a_reused_token_one_time() {
    let (world, client, first) = start(OFFLINE);
    world.refresh(&client, first.refresh()).ok();
    world.advance(10);
    let at = world.at(0);
    world.racing.before_write(move |store| {
        let revoked = now_or_never(store.revoke_user_grants(user(), at));
        revoked.unwrap().unwrap();
    });
    let answer = world.refresh(&client, first.refresh());
    assert_eq!(answer.error(), INVALID_GRANT);
    assert_eq!(world.reuse_events().len(), 0);
}

#[test]
fn oap_12_a_repeated_request_after_the_use_of_the_successor_revokes_the_grant() {
    let (world, client, first) = start(OFFLINE);
    let second = world.refresh(&client, first.refresh()).ok();
    let third = world.refresh(&client, second.refresh()).ok();
    assert_reuse(&world, &client, first.refresh(), third.refresh());
}

#[test]
fn oap_12_a_repeated_request_after_10_seconds_revokes_the_grant() {
    let (world, client, first) = start(OFFLINE);
    let second = world.refresh(&client, first.refresh()).ok();
    world.advance(10);
    assert_reuse(&world, &client, first.refresh(), second.refresh());
}

#[test]
fn oap_12_a_used_token_revokes_the_grant_also_after_its_expiry() {
    let (world, client, first) = start(OFFLINE);
    let mut last = world.refresh(&client, first.refresh()).ok();
    world.advance(29 * DAY);
    last = world.refresh(&client, last.refresh()).ok();
    world.advance(2 * DAY);
    assert!(world.stored(first.refresh()).unwrap().0.expires_at < world.at(0));
    assert_reuse(&world, &client, first.refresh(), last.refresh());
}

#[test]
fn cry_3_a_repeated_request_after_a_rotation_of_the_root_key_gives_the_same_successor() {
    let (world, client, first) = start(OFFLINE);
    let second = world.refresh(&client, first.refresh()).ok();
    assert_eq!(
        world
            .stored(first.refresh())
            .unwrap()
            .0
            .successor_key_version,
        Some(1)
    );
    let rotated = World::on(world.ports.clone(), |parts| {
        parts.config = OAuthProviderConfig::new("/authorize").subject_key_version(1);
        let second = (2, Secret::new(vec![0x43; 32]));
        parts.keyring = pqauth_core::Keyring::new([fixtures::root_key(), second]).unwrap();
        parts.seed = 900;
    });
    let repeated = rotated.refresh(&client, first.refresh()).ok();
    assert_eq!(repeated.refresh(), second.refresh());
    let third = rotated.refresh(&client, second.refresh()).ok();
    assert_eq!(
        rotated
            .stored(second.refresh())
            .unwrap()
            .0
            .successor_key_version,
        Some(2)
    );
    rotated.refresh(&client, third.refresh()).ok();
}

#[test]
fn cry_3_the_key_status_counts_the_successors_that_the_server_can_derive_again() {
    let (world, client, first) = start(OFFLINE);
    let count = |version: u32| {
        let cx = pqauth_core::Cx::system(&world.auth);
        let uses = world.auth.contracts().key_uses().iter();
        let counts = uses.map(|key| now_or_never(key.count(&cx, version)).unwrap().unwrap());
        counts.sum::<u64>()
    };
    let before = count(1);
    world.refresh(&client, first.refresh()).ok();
    assert_eq!(count(1), before + 1);
    assert_eq!(count(2), 0);
    world.advance(10);
    assert_eq!(count(1), before);
}

/// A different request uses the token after the read of this one. Thus this request is the
/// repeated one, and the two clients get the same successor.
#[test]
fn oap_12_two_requests_at_the_same_time_get_the_same_successor() {
    let signer = FakeSigner::default();
    let world = signer.world();
    let client = world.client();
    let first = world.tokens(&client, SCOPES);
    let token = first.refresh().to_owned();
    let answer = std::sync::Arc::new(std::sync::Mutex::new(None));
    let (other, header) = (answer.clone(), basic(&client.id, &client.secret));
    let service = world.service.clone();
    signer.at_next_signature(move || {
        *other.lock().unwrap() = Some(send(&service, &refresh_form(&token), &header));
    });
    let second = world.refresh(&client, first.refresh()).ok();
    let other = answer.lock().unwrap().take().unwrap().ok();
    assert_eq!(second.refresh(), other.refresh());
    assert_ne!(second.access(), other.access());
    let (row, _) = world.stored(first.refresh()).unwrap();
    assert!(row.used_at.is_some() && row.repeated_at.is_some());
    world.refresh(&client, second.refresh()).ok();
}

#[test]
fn oap_12_a_failed_signature_does_not_use_the_refresh_token() {
    let signer = FakeSigner::default();
    let world = signer.world();
    let client = world.client();
    let first = world.tokens(&client, SCOPES);
    signer.set_down(true);
    for _ in 0..3 {
        let answer = world.refresh(&client, first.refresh());
        assert_eq!(answer.error(), TEMPORARILY_UNAVAILABLE);
    }
    assert_eq!(world.stored(first.refresh()).unwrap().0.used_at, None);
    signer.set_down(false);
    let second = world.refresh(&client, first.refresh()).ok();
    // The repeated request also signs before it writes.
    signer.set_down(true);
    let answer = world.refresh(&client, first.refresh());
    assert_eq!(answer.error(), TEMPORARILY_UNAVAILABLE);
    signer.set_down(false);
    let repeated = world.refresh(&client, first.refresh()).ok();
    assert_eq!(repeated.refresh(), second.refresh());
}

#[test]
fn oap_12_a_revocation_during_the_signature_gives_no_token() {
    let signer = FakeSigner::default();
    let world = signer.world();
    let client = world.client();
    let first = world.tokens(&client, OFFLINE);
    let (store, at) = (world.ports.store.clone(), world.at(0));
    signer.at_next_signature(move || {
        let revoked = now_or_never(store.revoke_user_grants(user(), at));
        assert_eq!(revoked, Some(Ok(1)));
    });
    assert_eq!(
        world.refresh(&client, first.refresh()).error(),
        INVALID_GRANT
    );
}

// The lives

fn expiry(world: &World, token: &str) -> Timestamp {
    world.stored(token).unwrap().0.expires_at
}

#[test]
fn oap_2_an_offline_token_lives_30_days_from_its_issue_and_90_days_from_the_grant() {
    let (world, client, first) = start(OFFLINE);
    let end = world.at(90 * 86_400);
    assert_eq!(expiry(&world, first.refresh()), world.at(30 * 86_400));
    let mut last = first;
    for _ in 0..2 {
        world.advance(29 * DAY);
        last = world.refresh(&client, last.refresh()).ok();
        assert_eq!(expiry(&world, last.refresh()), world.at(30 * 86_400));
    }
    world.advance(29 * DAY);
    last = world.refresh(&client, last.refresh()).ok();
    assert_eq!(expiry(&world, last.refresh()), end);
    // The end is exact.
    world
        .ports
        .clock
        .advance(Duration::from_micros(3 * 86_400_000_000 - 1));
    last = world.refresh(&client, last.refresh()).ok();
    assert_eq!(expiry(&world, last.refresh()), end);
    world.ports.clock.advance(Duration::from_micros(1));
    assert_eq!(
        world.refresh(&client, last.refresh()).error(),
        INVALID_GRANT
    );
}

#[test]
fn oap_2_a_repeated_request_after_the_limit_of_90_days_gives_no_token() {
    let (world, client, mut last) = start(OFFLINE);
    for _ in 0..3 {
        world.advance(29 * DAY);
        last = world.refresh(&client, last.refresh()).ok();
    }
    world.advance(3 * DAY - 1);
    let successor = world.refresh(&client, last.refresh()).ok();
    world.advance(1);
    for _ in 0..2 {
        let answer = world.refresh(&client, last.refresh());
        assert_eq!(answer.error(), INVALID_GRANT);
        world.advance(1);
    }
    // The request does not show a copy of the token. Thus the grant and its rows do not change.
    assert!(!world.is_revoked(successor.refresh()));
    assert_eq!(world.stored(last.refresh()).unwrap().0.repeated_at, None);
    assert_eq!(world.reuse_events().len(), 0);
}

#[test]
fn oap_2_a_repeated_request_operates_after_the_expiry_of_only_the_old_token() {
    let (world, client, first) = start(OFFLINE);
    world.advance(30 * DAY - 1);
    let second = world.refresh(&client, first.refresh()).ok();
    world.advance(2);
    assert!(world.stored(first.refresh()).unwrap().0.expires_at < world.at(0));
    let repeated = world.refresh(&client, first.refresh()).ok();
    assert_eq!(repeated.refresh(), second.refresh());
    assert_eq!(world.reuse_events().len(), 0);
}

#[test]
fn oap_2_an_offline_token_that_no_client_uses_stops_after_30_days() {
    let (world, client, first) = start(OFFLINE);
    world.advance(30 * DAY);
    assert_eq!(
        world.refresh(&client, first.refresh()).error(),
        INVALID_GRANT
    );
    // The token was not used. Thus it is not a reuse.
    assert!(!world.is_revoked(first.refresh()));
    assert_eq!(world.reuse_events().len(), 0);
}

#[test]
fn oap_12_without_offline_access_the_tokens_stop_with_the_session() {
    let world = World::new();
    let client = world.client_with(|body| with(body, "token_format", json!("opaque")));
    let first = world.tokens(&client, SCOPES);
    // The session of the fixture has an absolute life of 365 days.
    assert_eq!(expiry(&world, first.refresh()), world.at(365 * 86_400));
    assert!(world.live(first.access()).is_some());
    end_sessions(&world);
    assert_eq!(
        world.refresh(&client, first.refresh()).error(),
        INVALID_GRANT
    );
    assert_eq!(world.live(first.access()), None);
}

#[test]
fn oap_12_with_offline_access_the_tokens_continue_after_the_session() {
    let world = World::new();
    let client = world.client_with(|body| with(body, "token_format", json!("opaque")));
    let first = world.tokens(&client, OFFLINE);
    end_sessions(&world);
    assert!(world.live(first.access()).is_some());
    let second = world.refresh(&client, first.refresh()).ok();
    assert!(world.live(second.access()).is_some());
    // The grant has no session. Thus the ID token has no sid.
    assert!(world.id_claims(&client, first.id()).get("sid").is_some());
    assert!(world.id_claims(&client, second.id()).get("sid").is_none());
}

// The account and the consent

#[test]
fn adm_2_a_ban_stops_a_refresh_token_at_once() {
    let (world, client, first) = start(OFFLINE);
    // The store has the ban, but the listener did not run.
    world.ban_with_sessions(user(), 30);
    assert_eq!(
        world.refresh(&client, first.refresh()).error(),
        INVALID_GRANT
    );
    assert!(!world.is_revoked(first.refresh()));
    world.advance(30);
    world.refresh(&client, first.refresh()).ok();
}

#[test]
fn oap_12_a_third_party_client_must_continue_to_have_the_consent() {
    let world = World::new();
    let client = world.client_with(|body| with(body, "consent_policy", json!("first_party")));
    let code = {
        let visitor = world.visitor(world.user(2, &[]));
        let id = visitor.start(&world, &request(&client, SCOPES));
        visitor.resume(&world, &id).code_of_redirect()
    };
    let first = world.token(&client, &code_form(&code)).ok();
    let second = world.refresh(&client, first.refresh()).ok();
    let body = json!({"consent_policy": "required"});
    assert_eq!(client.admin.patch(&world, &client.path, &body).status, 200);
    assert_eq!(
        world.refresh(&client, second.refresh()).error(),
        INVALID_GRANT
    );
}

/// The client was a first-party client. Then the user gave a consent that is smaller than the
/// grant, and the resource lost the other scope.
#[test]
fn oap_12_the_consent_must_have_each_scope_of_the_grant() {
    let world = World::new();
    let client = world.client_with(|body| with(body, "consent_policy", json!("first_party")));
    let visitor = world.visitor(world.user(2, &[]));
    let id = visitor.start(&world, &request(&client, SCOPES));
    let code = visitor.resume(&world, &id).code_of_redirect();
    let first = world.token(&client, &code_form(&code)).ok();
    let patch = |path, body| assert_eq!(client.admin.patch(&world, path, &body).status, 200);
    patch(&client.path, json!({"consent_policy": "required"}));
    visitor.code(&world, &request(&client, "openid email"));
    patch(&client.resource_path, json!({"scopes": ["project:write"]}));
    assert_eq!(
        world.refresh(&client, first.refresh()).error(),
        INVALID_GRANT
    );
}

#[test]
fn oap_12_the_client_must_continue_to_have_the_refresh_grant_and_the_resource() {
    let (world, client, first) = start(OFFLINE);
    let patch = |body| assert_eq!(client.admin.patch(&world, &client.path, &body).status, 200);
    patch(json!({"resources": []}));
    assert_eq!(
        world.refresh(&client, first.refresh()).error(),
        INVALID_GRANT
    );
    patch(json!({"resources": [client.resource], "grant_types": ["authorization_code"]}));
    assert_eq!(
        world.refresh(&client, first.refresh()).error(),
        UNAUTHORIZED_CLIENT
    );
    patch(json!({"grant_types": ["authorization_code", "refresh_token"]}));
    world.refresh(&client, first.refresh()).ok();
}

// The scopes and the resource

#[test]
fn oap_12_the_parameter_scope_makes_the_list_shorter_for_one_access_token() {
    let (world, client, first) = start(SCOPES);
    let form = refresh_form(first.refresh()).set("scope", "project:read project:read");
    let second = world.token(&client, &form).ok();
    assert_eq!(second.scope(), "project:read");
    assert!(!second.has("id_token"));
    assert_eq!(
        world.access_claims(second.access(), API)["scope"],
        "project:read"
    );
    let third = world.refresh(&client, second.refresh()).ok();
    assert_eq!(third.scope(), first.scope());
}

#[test]
fn oap_12_a_scope_that_the_grant_does_not_have_gives_invalid_scope() {
    let (world, client, first) = start("openid project:read");
    // The client and the resource have the scope, but the user did not give it.
    for scope in [
        "openid email",
        "project:write",
        "unknown",
        "openid  project:read",
    ] {
        let form = refresh_form(first.refresh()).set("scope", scope);
        assert_eq!(
            world.token(&client, &form).error(),
            INVALID_SCOPE,
            "{scope}"
        );
    }
    world.refresh(&client, first.refresh()).ok();
}

#[test]
fn oap_12_a_scope_that_the_administrator_removed_is_not_in_the_new_token() {
    let (world, client, first) = start(SCOPES);
    let body = json!({"scopes": ["project:write"]});
    assert_eq!(
        client
            .admin
            .patch(&world, &client.resource_path, &body)
            .status,
        200
    );
    let second = world.refresh(&client, first.refresh()).ok();
    assert_eq!(second.scope(), "email openid");
    let form = refresh_form(second.refresh()).set("scope", "project:read");
    assert_eq!(world.token(&client, &form).error(), INVALID_SCOPE);
    // The grant did not change. Thus the scope comes back with the resource.
    let body = json!({"scopes": ["project:read"]});
    assert_eq!(
        client
            .admin
            .patch(&world, &client.resource_path, &body)
            .status,
        200
    );
    let third = world.refresh(&client, second.refresh()).ok();
    assert_eq!(third.scope(), first.scope());
}

#[test]
fn oap_12_a_grant_without_a_session_stops_if_the_client_loses_offline_access() {
    let (world, client, first) = start(OFFLINE);
    let body = json!({"scopes": ["openid", "email", "project:read"]});
    assert_eq!(client.admin.patch(&world, &client.path, &body).status, 200);
    assert_eq!(
        world.refresh(&client, first.refresh()).error(),
        INVALID_GRANT
    );
}

#[test]
fn oap_12_a_refresh_can_name_the_issuer_if_the_grant_has_openid() {
    let (world, client, first) = start(OFFLINE);
    let form = refresh_form(first.refresh()).set("resource", ISSUER);
    let second = world.token(&client, &form).ok();
    assert_eq!(second.scope(), "email offline_access openid");
    // OAP-2: the token is opaque, also if the client and the resource have the format jwt.
    let live = world.live(second.access()).unwrap();
    assert_eq!(live.resource_id, None);
    assert_eq!(live.scopes, ["email", "offline_access", "openid"]);
    assert_eq!(second.body["expires_in"], 3600);
    let form = refresh_form(second.refresh()).set("resource", ISSUER);
    let answer = world.token(&client, &form.set("scope", "project:read"));
    assert_eq!(answer.error(), INVALID_SCOPE);
    // The grant continues to have its resource.
    let form = refresh_form(second.refresh()).set("resource", API);
    let third = world.token(&client, &form).ok();
    world.access_claims(third.access(), API);
    for other in ["https://other.example.com", "x"] {
        let form = refresh_form(third.refresh()).set("resource", other);
        assert_eq!(world.token(&client, &form).error(), INVALID_TARGET);
    }
}

#[test]
fn oap_12_a_refresh_cannot_name_the_issuer_without_openid() {
    let (world, client, first) = start("email project:read");
    let form = refresh_form(first.refresh()).set("resource", ISSUER);
    assert_eq!(world.token(&client, &form).error(), INVALID_TARGET);
    world.refresh(&client, first.refresh()).ok();
}
