//! The requests with a key: the resolver, the scopes, the limit and the refusals (AKY-1).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use http::Method;
use http::header::SET_COOKIE;
use pqauth_api_keys::BearerPermissions as _;
use pqauth_core::ErrorCode;
use pqauth_core::contracts::{Bearer, KeyOwner};
use pqauth_testkit::fixtures;
use serde_json::json;
use world::accounts::{Accounts, Read};
use world::{Answer, DAY, Organizations, State, World};

const UNAUTHENTICATED: (u16, &str) = (401, "unauthenticated");

#[test]
fn aky_1_the_identity_shows_the_key_and_its_owner() {
    let world = World::new();
    let client = world.client(1);
    let key = client.key(&world);
    let identity = Answer::of(&world.identity(&key.secret));
    assert_eq!(identity.status, 200);
    assert_eq!(
        identity.body,
        json!({
            "credential": "api_key",
            "principal": {"id": client.user, "kind": "user"},
            "key_id": key.id,
            "scopes": ["project:read"],
        })
    );
}

#[test]
fn aky_1_the_identity_shows_the_session_and_its_user() {
    let world = World::new();
    let client = world.client(1);
    let identity = client.get(&world, "/v1/identity");
    assert_eq!(
        identity.body,
        json!({
            "credential": "session",
            "principal": {"id": client.user, "kind": "user"},
            "session_id": client.session,
        })
    );
}

#[test]
fn aky_1_a_bearer_has_the_key_the_owner_and_the_scopes() {
    let world = World::new();
    let client = world.client(1);
    let key = client.key(&world);
    let bearer = world.bearer(&key.secret).unwrap().unwrap();
    let expected = Bearer::ApiKey {
        key_id: key.id(),
        owner: KeyOwner::from(client.user),
        scopes: vec![String::from("project:read")],
    };
    assert_eq!(bearer, expected);
    assert_eq!(bearer.permissions(), world::set(&["project:read"]));
}

#[test]
fn aky_1_a_user_who_loses_a_permission_loses_it_on_the_key_at_the_next_request() {
    let world = World::new();
    let client = world.client(1);
    let body = json!({"name": "ci", "scopes": ["project:read", "project:update"]});
    let key = client.create(&world, &body);
    assert_eq!(
        world.scopes(&key.secret),
        ["project:read", "project:update"]
    );
    world
        .users
        .give(client.user, &["project:read", "project:delete"]);
    assert_eq!(world.scopes(&key.secret), ["project:read"]);
    world.users.give(client.user, &[]);
    assert_eq!(world.scopes(&key.secret), [""; 0]);
    world.users.give(client.user, &["project:update"]);
    assert_eq!(world.scopes(&key.secret), ["project:update"]);
}

#[test]
fn aky_1_a_failure_of_the_callback_refuses_the_request() {
    let world = World::new();
    let key = world.client(1).key(&world);
    world.users.set_state(State::Failed);
    let refused = Answer::of(&world.identity(&key.secret));
    assert_eq!(refused.code(), (503, "unavailable"));
    let error = world.bearer(&key.secret).unwrap_err();
    assert_eq!(error.code(), ErrorCode::Unavailable);
}

#[test]
fn aky_1_a_callback_that_does_not_answer_in_time_refuses_the_request() {
    let world = World::with(
        |_| {},
        |builder| builder.hook_time_limit(core::time::Duration::ZERO),
    );
    let key = world.client(1).key(&world);
    world.users.set_state(State::Silent);
    let refused = Answer::of(&world.identity(&key.secret));
    assert_eq!(refused.code(), (503, "unavailable"));
}

#[test]
fn aky_1_each_key_that_the_server_does_not_accept_gives_the_same_answer() {
    let world = World::new();
    let client = world.client(1);
    let revoked = client.key(&world).clone();
    assert_eq!(client.delete(&world, &revoked.id).status, 204);
    let expired = client.key_for(&world, 300);
    world.advance(300);
    let deleted = world.client(2);
    let of_deleted_owner = deleted.key(&world);
    world.ports.store.soft_delete_user(deleted.user);

    let unknown = "pqk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let answers: Vec<_> = [
        unknown,
        "pqk_",
        "pqk_short",
        &format!("{unknown}A"),
        &revoked.secret,
        &expired.secret,
        &of_deleted_owner.secret,
    ]
    .iter()
    .map(|key| {
        let response = world.identity(key);
        let mut headers = response.headers().clone();
        headers.remove("x-request-id");
        let mut body = Answer::of(&response).body;
        body.as_object_mut().unwrap().remove("request_id");
        (response.status(), headers, body)
    })
    .collect();
    assert_eq!(answers[0].2["code"], "unauthenticated");
    assert_eq!(answers[0].0, 401);
    for answer in &answers {
        assert_eq!(*answer, answers[0]);
    }
}

#[test]
fn sto_19_a_restored_owner_has_the_key_again() {
    let world = World::new();
    let client = world.client(1);
    let key = client.key(&world);
    let users = world.auth.users();
    let deleted = pqauth_testkit::now_or_never(users.delete(client.user)).unwrap();
    deleted.unwrap();
    assert_eq!(world.identity(&key.secret).status(), 401);
    let restored = pqauth_testkit::now_or_never(users.restore(client.user)).unwrap();
    restored.unwrap();
    assert_eq!(world.identity(&key.secret).status(), 200);
    assert_eq!(world.scopes(&key.secret), ["project:read"]);
}

#[test]
fn aky_1_a_revocation_has_an_immediate_effect() {
    let world = World::new();
    let client = world.client(1);
    let key = client.key(&world);
    assert_eq!(world.identity(&key.secret).status(), 200);
    assert_eq!(client.delete(&world, &key.id).status, 204);
    assert_eq!(
        Answer::of(&world.identity(&key.secret)).code(),
        UNAUTHENTICATED
    );
    assert_eq!(
        client.get(&world, "/v1/api-keys").body,
        json!({"api_keys": []})
    );
}

#[test]
fn aky_1_a_key_is_refused_on_each_kind_of_session_route() {
    let world = World::with_many_creations(|_| {});
    let client = world.client(1);
    let key = client.key(&world);
    let own = format!("/v1/api-keys/{}", key.id);
    let of_principal = format!("/v1/principals/{}/api-keys", client.user);
    let routes = [
        // The routes of the kernel with a session and with a fresh session.
        (Method::GET, "/v1/sessions"),
        (Method::POST, "/v1/sessions/revoke"),
        (Method::DELETE, "/v1/session"),
        // A key cannot make, read, change or revoke a key.
        (Method::POST, "/v1/api-keys"),
        (Method::GET, "/v1/api-keys"),
        (Method::GET, &own),
        (Method::PATCH, &own),
        (Method::DELETE, &own),
        (Method::POST, &of_principal),
        (Method::GET, &of_principal),
    ];
    for (method, path) in routes {
        // The cookie is the session of the same user, and the session is fresh.
        for session in [None, Some(&client)] {
            let response = world.with_key_and_cookie(method.clone(), path, &key.secret, session);
            let answer = Answer::of(&response);
            assert_eq!(answer.code(), (403, "permission_denied"), "{method} {path}");
            assert!(response.headers().get(SET_COOKIE).is_none());
        }
    }
    assert_eq!(client.get(&world, "/v1/sessions").status, 200);
}

#[test]
fn aky_1_a_key_with_a_session_cookie_of_a_different_user_is_not_a_session() {
    let world = World::new();
    let client = world.client(1);
    let other = world.client(2);
    let key = client.key(&world);
    let cookie = Some(&other);
    let response = world.with_key_and_cookie(Method::GET, "/v1/identity", &key.secret, cookie);
    let identity = Answer::of(&response).body;
    assert_eq!(identity["credential"], "api_key");
    assert_eq!(identity["principal"]["id"], client.user.to_string());

    // A key that the server does not accept does not give the session of the cookie.
    client.delete(&world, &key.id);
    let response = world.with_key_and_cookie(Method::GET, "/v1/identity", &key.secret, cookie);
    assert_eq!(Answer::of(&response).code(), UNAUTHENTICATED);
}

#[test]
fn aky_1_over_the_limit_of_the_key_the_answer_is_rate_limited() {
    let world = World::new();
    let client = world.client(1);
    let body = json!({"name": "ci", "scopes": ["project:read"], "rate_limit": 2});
    let key = client.create(&world, &body);
    let other = client.key(&world);
    assert_eq!(world.identity(&key.secret).status(), 200);
    assert_eq!(world.identity(&key.secret).status(), 200);
    let refused = world.identity(&key.secret);
    assert_eq!(Answer::of(&refused).code(), (429, "rate_limited"));
    assert!(refused.headers().contains_key("retry-after"));
    assert_eq!(world.identity(&other.secret).status(), 200);
    world.advance(60);
    assert_eq!(world.identity(&key.secret).status(), 200);
}

#[test]
fn aky_1_the_server_writes_last_used_at_one_time_in_a_minute_at_maximum() {
    let world = World::new();
    let client = world.client(1);
    let key = client.key(&world);
    let used = || world.last_used_at(client.user, key.id());
    assert_eq!(used(), None);
    let first = world.now();
    world.identity(&key.secret);
    assert_eq!(used(), Some(first));
    world.advance(59);
    world.identity(&key.secret);
    assert_eq!(used(), Some(first));
    world.advance(1);
    world.identity(&key.secret);
    assert_eq!(used(), Some(world.now()));
    let shown = client.get(&world, &format!("/v1/api-keys/{}", key.id)).body;
    assert_eq!(shown["last_used_at"], json!(world.now()));
}

#[test]
fn aky_1_the_count_of_the_active_keys_has_no_expired_key() {
    let world = World::with_many_creations(|_| {});
    let client = world.client(1);
    client.key(&world);
    client.key(&world);
    client.key_for(&world, 300);
    world.client(2).key(&world);
    let cx = pqauth_core::Cx::system(&world.auth);
    let count = || {
        let count = pqauth_core::contracts::active_key_count(&cx, client.user);
        pqauth_testkit::now_or_never(count).unwrap()
    };
    assert_eq!(count(), Some(3));
    world.advance(300);
    assert_eq!(count(), Some(2));
    world.advance(90 * DAY);
    assert_eq!(count(), Some(0));
}

#[test]
fn adm_2_a_key_of_a_disabled_user_does_not_operate_while_the_account_is_disabled() {
    let accounts = Accounts::default();
    let world = World::with(|_| {}, |builder| builder.feature(accounts.clone()));
    let key = world.client(1).key(&world);
    accounts.next(&[Read::Disabled]);
    let refused = Answer::of(&world.identity(&key.secret));
    assert_eq!(refused.code(), UNAUTHENTICATED);
    // The server did not delete the key.
    assert_eq!(world.identity(&key.secret).status(), 200);
    accounts.next(&[Read::Failed]);
    let refused = Answer::of(&world.identity(&key.secret));
    assert_eq!(refused.code(), (503, "unavailable"));
}

#[test]
fn adm_2_a_key_of_an_organization_operates_also_when_its_creator_is_disabled() {
    let accounts = Accounts::default();
    let manager = fixtures::user_id(1);
    let world = World::with(
        |_| {},
        |builder| {
            let builder = builder.feature(Organizations { manager });
            builder.feature(accounts.clone())
        },
    );
    let path = format!("/v1/principals/{}/api-keys", world.organization(8));
    let body = json!({"name": "ci", "scopes": ["project:read"]});
    let key = world
        .client(1)
        .send(&world, Method::POST, &path, &body)
        .key();
    accounts.next(&[Read::Disabled; 4]);
    assert_eq!(world.identity(&key.secret).status(), 200);
}
