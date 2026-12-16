//! The routes of the keys: creation, list, change and revocation (AKY-1, AKY-3).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use http::Method;
use pqauth_core::ErrorCode;
use pqauth_core::contracts::KeyAction;
use pqauth_core::events::{Actor, EventKind, KeyChange, Principal};
use pqauth_core::mail::OutboundEmail;
use pqauth_testkit::fixtures;
use pqauth_types::{PrincipalId, Timestamp};
use serde_json::{Value, json};
use world::{Answer, Client, DAY, ONE_ACTION, Organizations, State, World};

const DENIED: (u16, &str) = (422, "validation_failed");
const NOT_FOUND: (u16, &str) = (404, "not_found");
const REAUTHENTICATE: (u16, &str) = (403, "reauthentication_required");

fn input(scopes: &[&str]) -> Value {
    json!({"name": "ci", "scopes": scopes})
}

fn time(value: &Value) -> Timestamp {
    serde_json::from_value(value.clone()).unwrap()
}

#[test]
fn aky_1_the_creation_gives_the_key_and_its_secret_one_time() {
    let world = World::new();
    let client = world.client(1);
    let body = json!({
        "name": "Deploy script", "scopes": ["project:update", "project:read", "project:read"],
        "rate_limit": 60,
    });
    let key = client.create(&world, &body);

    let shown = key.secret.strip_prefix("pqk_").unwrap();
    assert_eq!(shown.len(), 43);
    assert_eq!(key.body["display_prefix"], shown[..8]);
    assert_eq!(key.body["name"], "Deploy script");
    assert_eq!(
        key.body["scopes"],
        json!(["project:read", "project:update"])
    );
    assert_eq!(key.body["rate_limit"], 60);
    assert_eq!(key.body["owner_id"], client.user.to_string());
    assert_eq!(key.body["created_by"], client.user.to_string());
    assert_eq!(time(&key.body["created_at"]), world.now());
    assert_eq!(time(&key.body["expires_at"]), world.later(90 * DAY));
    assert_eq!(key.body.get("last_used_at"), None);

    let list = client.get(&world, "/v1/api-keys");
    assert_eq!(list.body, json!({"api_keys": [key.body]}));
    let one = client.get(&world, &format!("/v1/api-keys/{}", key.id));
    assert_eq!(one.body, key.body);
    assert!(!list.body.to_string().contains(&shown[8..]));
}

#[test]
fn aky_1_the_list_has_the_keys_from_the_oldest_to_the_newest() {
    let world = World::new();
    let client = world.client(1);
    let mut ids = Vec::new();
    for _ in 0..3 {
        ids.push(client.key(&world).id);
        world.advance(1);
    }
    let list = client.get(&world, "/v1/api-keys").body;
    let keys = list["api_keys"].as_array().unwrap();
    let listed: Vec<_> = keys.iter().map(|key| key["id"].as_str().unwrap()).collect();
    assert_eq!(listed, ids);
}

#[test]
fn aky_1_a_name_has_1_to_100_characters() {
    let world = World::with_many_creations(|_| {});
    let client = world.client(1);
    let create =
        |name: &str| client.post(&world, &json!({"name": name, "scopes": ["project:read"]}));
    assert_eq!(create(&"é".repeat(100)).status, 200);
    assert_eq!(create("a").status, 200);
    assert_eq!(create(&"é".repeat(101)).field(), ("name", "too_long"));
    assert_eq!(create("").field(), ("name", "required"));
    assert_eq!(create("  ").field(), ("name", "required"));
    assert_eq!(create("ci\r\nBcc: x").field(), ("name", "invalid"));
}

#[test]
fn aky_1_a_key_must_have_a_minimum_of_one_scope_in_the_form_resource_action() {
    let world = World::with_many_creations(|_| {});
    let client = world.client(1);
    let create = |scopes: &[&str]| client.post(&world, &input(scopes));
    assert_eq!(create(&[]).field(), ("scopes", "required"));
    assert_eq!(create(&["project"]).field(), ("scopes", "invalid"));
    assert_eq!(create(&["project:*"]).field(), ("scopes", "invalid"));
    assert_eq!(
        create(&["project:read"; 101]).field(),
        ("scopes", "too_many")
    );
    assert_eq!(client.post(&world, &json!({"name": "ci"})).code(), DENIED);
}

#[test]
fn aky_1_a_user_cannot_give_a_scope_that_the_user_does_not_have_at_creation() {
    let world = World::new();
    let client = world.client(1);
    let denied = client.post(&world, &input(&["project:read", "project:delete"]));
    assert_eq!(denied.field(), ("scopes", "not_permitted"));
    let list = client.get(&world, "/v1/api-keys").body;
    assert_eq!(list, json!({"api_keys": []}));
}

#[test]
fn aky_1_a_user_cannot_give_a_scope_that_the_user_does_not_have_at_a_change() {
    let world = World::new();
    let client = world.client(1);
    let key = client.key(&world);
    let change = |scopes: &[&str]| client.patch(&world, &key.id, &json!({"scopes": scopes}));
    let denied = change(&["project:read", "project:delete"]);
    assert_eq!(denied.field(), ("scopes", "not_permitted"));
    assert_eq!(change(&[]).field(), ("scopes", "required"));
    assert_eq!(world.scopes(&key.secret), ["project:read"]);

    let changed = change(&["project:update"]);
    assert_eq!(changed.body["scopes"], json!(["project:update"]));
    assert_eq!(world.scopes(&key.secret), ["project:update"]);

    // The user loses the permission. Thus the same list is not permitted again.
    world.users.give(client.user, &["project:read"]);
    let denied = change(&["project:update"]);
    assert_eq!(denied.field(), ("scopes", "not_permitted"));
}

#[test]
fn aky_1_a_failure_of_the_callback_refuses_the_creation() {
    let world = World::new();
    let client = world.client(1);
    world.users.set_state(State::Failed);
    let refused = client.post(&world, &input(&["project:read"]));
    assert_eq!(refused.code(), (503, "unavailable"));
}

#[test]
fn aky_1_a_fixed_set_gives_each_user_the_same_permissions() {
    let world = World::with(
        |config| {
            let fixed = pqauth_api_keys::ApiKeysConfig::with_fixed_permissions(world::set(&[
                "report:read",
            ]));
            *config = fixed;
        },
        |builder| builder,
    );
    let client = world.client(1);
    let key = client.create(&world, &input(&["report:read"]));
    assert_eq!(world.scopes(&key.secret), ["report:read"]);
    let denied = client.post(&world, &input(&["project:read"]));
    assert_eq!(denied.field(), ("scopes", "not_permitted"));
}

#[test]
fn aky_1_without_a_source_of_permissions_the_builder_gives_an_error() {
    let ports = pqauth_testkit::TestPorts::new();
    let config = pqauth_api_keys::ApiKeysConfig::default();
    let feature = pqauth_api_keys::ApiKeysFeature::new(config, ports.store.clone());
    let built = pqauth_testkit::builder(&ports)
        .unwrap()
        .feature(feature)
        .build();
    let error = format!(
        "{:?}",
        built.err().expect("the configuration is not complete")
    );
    assert!(error.contains("permissions"), "{error}");
}

#[test]
fn aky_1_the_expiry_time_is_in_the_limits_of_the_configuration() {
    let world = World::with_many_creations(|_| {});
    let client = world.client(1);
    let create = |expires_at: Timestamp| {
        let mut body = input(&["project:read"]);
        body["expires_at"] = json!(expires_at);
        client.post(&world, &body)
    };
    assert_eq!(
        create(world.later(299)).field(),
        ("expires_at", "too_early")
    );
    assert_eq!(create(world.later(300)).status, 200);
    assert_eq!(create(world.later(365 * DAY)).status, 200);
    let late = create(world.later(365 * DAY + 1));
    assert_eq!(late.field(), ("expires_at", "too_late"));
}

#[test]
fn aky_1_no_expiry_is_available_only_if_the_application_permits_it() {
    let body = json!({"name": "ci", "scopes": ["project:read"], "no_expiry": true});
    let world = World::new();
    let client = world.client(1);
    let denied = client.post(&world, &body);
    assert_eq!(denied.field(), ("no_expiry", "not_permitted"));
    let key = client.key(&world);
    let denied = client.patch(&world, &key.id, &json!({"expires_at": null}));
    assert_eq!(denied.field(), ("expires_at", "required"));

    let world = World::with(|config| config.allow_no_expiry = true, |builder| builder);
    let client = world.client(1);
    let key = client.create(&world, &body);
    assert_eq!(key.body.get("expires_at"), None);
    world.advance(5_000 * DAY);
    assert_eq!(world.identity(&key.secret).status(), 200);

    // An absent expiry time gives the default life, and never "no expiry".
    let client = world.session(client.user, 1);
    let key = client.key(&world);
    assert_eq!(time(&key.body["expires_at"]), world.later(90 * DAY));
    let changed = client.patch(&world, &key.id, &json!({"expires_at": null}));
    assert_eq!(changed.body.get("expires_at"), None);
    let mut both = body.clone();
    both["expires_at"] = json!(world.later(DAY));
    assert_eq!(client.post(&world, &both).field().0, "no_expiry");
}

#[test]
fn aky_1_an_owner_can_have_a_maximum_count_of_keys() {
    let world = World::with_many_creations(|config| config.max_keys = 2);
    let client = world.client(1);
    let first = client.key(&world);
    client.key(&world);
    let refused = client.post(&world, &input(&["project:read"]));
    assert_eq!(refused.code(), (409, "conflict"));
    // The keys of a different owner do not count, and a revocation makes a place.
    world.client(2).key(&world);
    assert_eq!(client.delete(&world, &first.id).status, 204);
    client.key(&world);
}

#[test]
fn aky_1_a_limit_is_a_minimum_of_one_request() {
    let world = World::new();
    let client = world.client(1);
    for limit in [0, u64::from(u32::MAX)] {
        let mut body = input(&["project:read"]);
        body["rate_limit"] = json!(limit);
        let refused = client.post(&world, &body);
        assert_eq!(refused.field(), ("rate_limit", "out_of_range"));
    }
}

#[test]
fn aky_1_creation_change_and_revocation_must_have_a_fresh_session() {
    let world = World::new();
    let fresh = world.client(1);
    let key = fresh.key(&world);
    world.advance(DAY);
    // The session is not fresh now.
    let client = fresh;
    assert_eq!(
        client.post(&world, &input(&["project:read"])).code(),
        REAUTHENTICATE
    );
    let change = json!({"name": "new"});
    assert_eq!(
        client.patch(&world, &key.id, &change).code(),
        REAUTHENTICATE
    );
    assert_eq!(client.delete(&world, &key.id).code(), REAUTHENTICATE);
    let path = format!("/v1/principals/{}/api-keys", client.user);
    let one = format!("{path}/{}", key.id);
    let send = |method, path: &str, body: &Value| client.send(&world, method, path, body);
    let create = input(&["project:read"]);
    assert_eq!(send(Method::POST, &path, &create).code(), REAUTHENTICATE);
    assert_eq!(send(Method::PATCH, &one, &change).code(), REAUTHENTICATE);
    assert_eq!(
        send(Method::DELETE, &one, &json!({})).code(),
        REAUTHENTICATE
    );

    // A list and a read must have a session only.
    assert_eq!(client.get(&world, "/v1/api-keys").status, 200);
    assert_eq!(
        client
            .get(&world, &format!("/v1/api-keys/{}", key.id))
            .status,
        200
    );
    assert_eq!(client.get(&world, &path).status, 200);
    assert_eq!(client.get(&world, &one).status, 200);
}

#[test]
fn aky_1_a_change_writes_only_the_fields_of_the_request() {
    let world = World::new();
    let client = world.client(1);
    let mut body = input(&["project:read"]);
    body["rate_limit"] = json!(5);
    let key = client.create(&world, &body);
    let changed = client.patch(&world, &key.id, &json!({"name": "new"}));
    let mut expected = key.body.clone();
    expected["name"] = json!("new");
    assert_eq!(changed.body, expected);

    let expires_at = world.later(100 * DAY);
    let body = json!({"rate_limit": null, "expires_at": expires_at});
    let changed = client.patch(&world, &key.id, &body).body;
    assert_eq!(changed.get("rate_limit"), None);
    assert_eq!(time(&changed["expires_at"]), expires_at);
    assert_eq!(changed["name"], "new");

    let late = json!({"expires_at": world.later(366 * DAY)});
    assert_eq!(
        client.patch(&world, &key.id, &late).field(),
        ("expires_at", "too_late")
    );
    // API-2: a name and the scopes have no null.
    for body in [json!({"name": null}), json!({"scopes": null})] {
        assert_eq!(client.patch(&world, &key.id, &body).code(), DENIED);
    }
    let unchanged = client.patch(&world, &key.id, &json!({}));
    assert_eq!(unchanged.body, changed);
}

#[test]
fn aky_1_an_expired_key_stays_in_the_list_and_cannot_change() {
    let world = World::new();
    let client = world.client(1);
    let key = client.key_for(&world, 300);
    world.advance(300);
    let change = json!({"expires_at": world.later(DAY)});
    let refused = client.patch(&world, &key.id, &change);
    assert_eq!(refused.code(), (409, "conflict"));
    let list = client.get(&world, "/v1/api-keys").body;
    assert_eq!(list["api_keys"][0]["id"], key.id);
    assert_eq!(client.delete(&world, &key.id).status, 204);
}

/// Sends each request for the key `id` of `owner` through the two groups of routes.
fn each_route(world: &World, client: &Client, owner: &str, id: &str) -> Vec<Answer> {
    let change = json!({"name": "stolen"});
    let mut answers = Vec::new();
    for path in [
        format!("/v1/api-keys/{id}"),
        format!("/v1/principals/{owner}/api-keys/{id}"),
        format!("/v1/principals/{}/api-keys/{id}", client.user),
    ] {
        answers.push(client.get(world, &path));
        answers.push(client.send(world, Method::PATCH, &path, &change));
        answers.push(client.send(world, Method::DELETE, &path, &json!({})));
    }
    answers
}

#[test]
fn aky_1_a_key_of_a_different_owner_gives_not_found_in_each_route() {
    let world = World::new();
    let owner = world.client(1);
    let other = world.client(2);
    let key = owner.key(&world);
    for answer in each_route(&world, &other, &owner.user.to_string(), &key.id) {
        assert_eq!(answer.code(), NOT_FOUND);
    }
    assert_eq!(world.scopes(&key.secret), ["project:read"]);
    let one = owner.get(&world, &format!("/v1/api-keys/{}", key.id));
    assert_eq!(one.body["name"], "ci");
}

#[test]
fn aky_3_the_policy_of_the_kind_user_permits_only_the_user() {
    let world = World::new();
    let owner = world.client(1);
    let path = format!("/v1/principals/{}/api-keys", owner.user);
    let key = owner
        .send(&world, Method::POST, &path, &input(&["project:read"]))
        .key();
    assert_eq!(
        owner.get(&world, &path).body,
        json!({"api_keys": [key.body]})
    );
    assert_eq!(
        owner.get(&world, "/v1/api-keys").body["api_keys"][0],
        key.body
    );

    let other = world.client(2);
    assert_eq!(other.get(&world, &path).code(), NOT_FOUND);
    let create = other.send(&world, Method::POST, &path, &input(&["project:read"]));
    assert_eq!(create.code(), NOT_FOUND);
}

#[test]
fn aky_3_an_unknown_principal_and_a_kind_with_no_policy_give_the_same_not_found() {
    let world = World::with_many_creations(|_| {});
    let client = world.client(1);
    let owner = world.client(2);
    let kind_without_policy = world.organization(8);
    let unknown = PrincipalId::from(fixtures::user_id(9));
    let refused = |id: PrincipalId| {
        let path = format!("/v1/principals/{id}/api-keys");
        let list = client.get(&world, &path);
        let create = client.send(&world, Method::POST, &path, &input(&["project:read"]));
        assert_eq!(list.code(), NOT_FOUND);
        // The body has a request identifier in some answers. The code and the status are equal.
        assert_eq!(create.code(), NOT_FOUND);
        (list.body["detail"].clone(), create.body["detail"].clone())
    };
    let expected = refused(unknown);
    assert_eq!(refused(kind_without_policy), expected);
    assert_eq!(refused(owner.user.into()), expected);
    world.ports.store.soft_delete_user(owner.user);
    assert_eq!(refused(owner.user.into()), expected);
}

#[test]
fn aky_3_a_policy_of_a_different_kind_gives_its_rules_to_the_same_routes() {
    let manager = fixtures::user_id(1);
    let world = World::with(|_| {}, |builder| builder.feature(Organizations { manager }));
    let client = world.client(1);
    let id = world.organization(8);
    let path = format!("/v1/principals/{id}/api-keys");
    let denied = client.send(&world, Method::POST, &path, &input(&["project:update"]));
    assert_eq!(denied.field(), ("scopes", "not_permitted"));
    let key = client
        .send(&world, Method::POST, &path, &input(&["project:read"]))
        .key();
    assert_eq!(key.body["owner_id"], id.to_string());
    assert_eq!(key.body["created_by"], client.user.to_string());
    // The key belongs to the organization, and not to the user who made it.
    assert_eq!(
        client.get(&world, "/v1/api-keys").body,
        json!({"api_keys": []})
    );
    let of_user = client.get(&world, &format!("/v1/api-keys/{}", key.id));
    assert_eq!(of_user.code(), NOT_FOUND);

    // The answer of the policy has one more scope. The key does not get it.
    let identity = Answer::of(&world.identity(&key.secret));
    assert_eq!(
        identity.body,
        json!({
            "credential": "api_key",
            "principal": {"id": id, "kind": "organization"},
            "key_id": key.id,
            "scopes": ["project:read"],
        })
    );
    let bearer = world.bearer(&key.secret).unwrap().unwrap();
    let pqauth_core::contracts::Bearer::ApiKey { owner, .. } = bearer else {
        panic!("the bearer is not a key");
    };
    assert_eq!(owner.user(), None);

    let other = world.client(2);
    assert_eq!(other.get(&world, &path).code(), NOT_FOUND);
    let one = format!("{path}/{}", key.id);
    let changed = client.send(&world, Method::PATCH, &one, &json!({"name": "new"}));
    assert_eq!(changed.body["name"], "new");
    assert_eq!(
        client.send(&world, Method::DELETE, &one, &json!({})).status,
        204
    );
    assert_eq!(world.identity(&key.secret).status(), 401);
}

#[test]
fn aky_3_the_policy_gets_the_action_of_each_route() {
    let manager = fixtures::user_id(1);
    let world = World::with(|_| {}, |builder| builder.feature(Organizations { manager }));
    let id = world.organization(8);
    let path = format!("/v1/principals/{id}/api-keys");
    let client = world.client(1);
    let key = client.send(&world, Method::POST, &path, &input(&["project:read"]));
    let one = format!("{path}/{}", key.key().id);
    for (n, permitted) in ONE_ACTION {
        // One address can create only some keys in one minute (ARC-7).
        world.advance(61);
        let client = world.client(n);
        let requests = [
            (
                KeyAction::Create,
                Method::POST,
                &path,
                input(&["project:read"]),
            ),
            (KeyAction::Read, Method::GET, &path, json!({})),
            (KeyAction::Read, Method::GET, &one, json!({})),
            (
                KeyAction::Update,
                Method::PATCH,
                &one,
                json!({"name": "new"}),
            ),
            (KeyAction::Delete, Method::DELETE, &one, json!({})),
        ];
        for (action, method, path, body) in requests {
            let answer = client.send(&world, method, path, &body);
            if action == permitted {
                assert!(answer.status < 300, "{action:?}: {answer:?}");
            } else {
                assert_eq!(answer.code(), NOT_FOUND, "{action:?} for {permitted:?}");
            }
        }
    }
}

#[test]
fn aky_3_the_policy_gets_the_action_together_with_the_scopes() {
    let manager = fixtures::user_id(1);
    let world = World::with(|_| {}, |builder| builder.feature(Organizations { manager }));
    let path = format!("/v1/principals/{}/api-keys", world.organization(8));
    // The user 41 can only create a key, and the user 43 can only change one.
    let creator = world.client(41);
    let key = creator.send(&world, Method::POST, &path, &input(&["project:read"]));
    let one = format!("{path}/{}", key.key().id);
    let body = json!({"scopes": ["project:read"]});
    let changed = world.client(43).send(&world, Method::PATCH, &one, &body);
    assert_eq!(changed.status, 200, "{changed:?}");
}

#[test]
fn api_2_a_malformed_identifier_gives_malformed_request() {
    let world = World::new();
    let client = world.client(1);
    let own = format!("/v1/principals/{}/api-keys/x", client.user);
    for path in ["/v1/api-keys/x", "/v1/principals/x/api-keys", &own] {
        assert_eq!(client.get(&world, path).code(), (400, "malformed_request"));
    }
}

#[test]
fn aky_1_an_event_shows_each_creation_change_and_revocation() {
    let world = World::new();
    let client = world.client(1);
    let key = client.key(&world);
    client.patch(&world, &key.id, &json!({"name": "new"}));
    client.delete(&world, &key.id);
    // A request that changes nothing gives no event.
    client.delete(&world, &key.id);
    let change = KeyChange { key_id: key.id() };
    let events = world.key_events();
    let kinds: Vec<_> = events.iter().map(|event| event.kind.clone()).collect();
    assert_eq!(
        kinds,
        [
            EventKind::ApiKeyCreated(change),
            EventKind::ApiKeyChanged(change),
            EventKind::ApiKeyRevoked(change),
        ]
    );
    for event in events {
        assert_eq!(event.actor, Actor::User(client.user));
        assert_eq!(event.subject, Some(client.user.into()));
    }
}

#[test]
fn plt_2_aky_3_the_subject_of_an_event_of_a_key_of_an_organization_is_the_organization() {
    let manager = fixtures::user_id(1);
    let world = World::with(|_| {}, |builder| builder.feature(Organizations { manager }));
    let client = world.client(1);
    let organization = Principal {
        id: world.organization(8),
        kind: world::organization(),
    };
    let path = format!("/v1/principals/{}/api-keys", organization.id);
    let key = client
        .send(&world, Method::POST, &path, &input(&["project:read"]))
        .key();
    let one = format!("{path}/{}", key.id);
    client.send(&world, Method::PATCH, &one, &json!({"name": "new"}));
    client.send(&world, Method::DELETE, &one, &json!({}));
    let change = KeyChange { key_id: key.id() };
    let events: Vec<_> = world
        .key_events()
        .into_iter()
        .map(|event| (event.kind, event.actor, event.subject))
        .collect();
    let expected = |kind| (kind, Actor::User(client.user), Some(organization.clone()));
    assert_eq!(
        events,
        [
            expected(EventKind::ApiKeyCreated(change)),
            expected(EventKind::ApiKeyChanged(change)),
            expected(EventKind::ApiKeyRevoked(change)),
        ]
    );
}

#[test]
fn aky_1_the_secret_is_only_in_the_response_of_the_creation() {
    let world = World::new();
    let client = world.client(1);
    let key = client.key(&world);
    assert_eq!(world.identity(&key.secret).status(), 200);
    let hidden = &key.secret["pqk_".len() + 8..];
    let bearer = world.bearer(&key.secret).unwrap().unwrap();
    let store = &world.ports.store;
    let one = client.get(&world, &format!("/v1/api-keys/{}", key.id));
    let texts = [
        format!("{:?}", world.events.events()),
        format!("{:?}", world.messages()),
        format!("{bearer:?}"),
        format!("{store:?}"),
        client.get(&world, "/v1/api-keys").body.to_string(),
        one.body.to_string(),
        Answer::of(&world.identity(&key.secret)).body.to_string(),
    ];
    for text in texts {
        assert!(!text.contains(hidden), "{text}");
    }
    let secret = pqauth_api_keys::KeySecret(pqauth_types::Secret::new(key.secret.clone()));
    assert_eq!(format!("{secret:?}"), "[REDACTED]");
}

#[test]
fn aky_1_the_debug_form_of_the_response_of_the_creation_shows_no_secret() {
    let world = World::new();
    let client = world.client(1);
    let body = input(&["project:read"]);
    let response = client.response(&world, Method::POST, "/v1/api-keys", &body);
    let secret = Answer::of(&response).key().secret;
    let text = format!("{response:?}");
    assert!(!text.contains(&secret["pqk_".len()..]), "{text}");
}

#[test]
fn arc_7_the_two_creation_routes_have_the_limit_of_the_class_send() {
    for own in [true, false] {
        let manager = fixtures::user_id(1);
        let world = World::with(|_| {}, |builder| builder.feature(Organizations { manager }));
        let client = world.client(1);
        let path = if own {
            String::from("/v1/api-keys")
        } else {
            format!("/v1/principals/{}/api-keys", world.organization(8))
        };
        let create = || client.send(&world, Method::POST, &path, &input(&["project:read"]));
        // The class `send` permits 3 requests in one minute for one client address.
        for _ in 0..3 {
            assert_eq!(create().status, 200, "{path}");
        }
        assert_eq!(create().code(), (429, "rate_limited"), "{path}");
        // The other routes of the feature send no message. They keep the class `default`.
        assert_eq!(client.get(&world, &path).status, 200, "{path}");
        world.advance(60);
        assert_eq!(create().status, 200, "{path}");
    }
}

#[test]
fn aky_1_the_creator_gets_the_message_api_key_created() {
    let world = World::new();
    let client = world.client(1);
    let key = client.key(&world);
    let messages = world.messages();
    let [OutboundEmail::ApiKeyCreated(message)] = messages.as_slice() else {
        panic!("{messages:?}");
    };
    assert_eq!(message.to.as_str(), "user1@example.com");
    assert_eq!(message.key_name, "ci");
    assert_eq!(key.body["display_prefix"], message.key_prefix.as_str());
    assert_eq!(message.expires_at, Some(world.later(90 * DAY)));
    assert_eq!(message.occurred_at, world.now());
    assert!(message.request.client_address.is_some());
}

#[test]
fn aky_3_the_creator_of_a_key_of_an_organization_gets_the_message() {
    let manager = fixtures::user_id(1);
    let world = World::with(|_| {}, |builder| builder.feature(Organizations { manager }));
    let client = world.client(1);
    let path = format!("/v1/principals/{}/api-keys", world.organization(8));
    client
        .send(&world, Method::POST, &path, &input(&["project:read"]))
        .key();
    let messages = world.messages();
    let [OutboundEmail::ApiKeyCreated(message)] = messages.as_slice() else {
        panic!("{messages:?}");
    };
    assert_eq!(message.to.as_str(), "user1@example.com");
}

#[test]
fn arc_10_the_feature_must_have_a_mailer() {
    use pqauth_core::feature::{Feature as _, RequiredPort};
    let store = pqauth_testkit::MemoryStore::new();
    let config = pqauth_api_keys::ApiKeysConfig::default();
    let feature = pqauth_api_keys::ApiKeysFeature::new(config, store);
    assert_eq!(feature.required_ports(), [RequiredPort::Mailer]);
    assert_eq!(ErrorCode::Unavailable.as_str(), "unavailable");
}
