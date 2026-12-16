//! The consents of a user: the list and the removal (OAP-7, API-8, PLT-2).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use http::Method;
use pqauth_types::UserId;
use serde_json::{Value, json};
use world::flow::{API, Client, Params, Visitor};
use world::{Answer, DENIED, ISSUER, NOT_FOUND, UNAUTHENTICATED, World, confidential, with};

const CONSENTS: &str = "/v1/oauth/consents";

fn list(world: &World, visitor: &Visitor, query: &str) -> Answer {
    let path = format!("{CONSENTS}{query}");
    visitor.call(world, &Method::GET, &path, &json!({}))
}

fn remove(world: &World, visitor: &Visitor, id: &str) -> Answer {
    let path = format!("{CONSENTS}/{id}");
    visitor.call(world, &Method::DELETE, &path, &json!({}))
}

fn consents(world: &World, visitor: &Visitor) -> Vec<Value> {
    let answer = list(world, visitor, "");
    assert_eq!(answer.status, 200, "{answer:?}");
    answer.body["consents"].as_array().unwrap().clone()
}

fn for_resource(client: &Client) -> Params {
    Params::new(client)
        .set("scope", "openid project:read")
        .add("resource", API)
}

/// A user who accepted a request for the issuer, then one for the resource.
fn with_two(world: &World, client: &Client, n: u8) -> (UserId, Visitor) {
    let user = world.user(n, &[]);
    let visitor = world.visitor(user);
    visitor.code(world, &Params::new(client));
    world.advance(1);
    visitor.code(world, &for_resource(client));
    (user, visitor)
}

#[test]
fn oap_7_the_list_shows_the_client_the_resource_and_the_scopes() {
    let world = World::new();
    let client = world.client();
    let visitor = world.visitor(world.user(2, &[]));
    assert_eq!(list(&world, &visitor, "").body, json!({"consents": []}));
    let first = world.at(0);
    visitor.code(&world, &Params::new(&client));
    world.advance(1);
    let second = world.at(0);
    visitor.code(&world, &for_resource(&client));
    world.advance(1);
    visitor.code(&world, &Params::new(&client).set("scope", "email"));
    let found = consents(&world, &visitor);
    assert_eq!(found.len(), 2);
    let expected = [
        json!({
            "id": found[0]["id"],
            "client_id": client.id,
            "client_name": "Web",
            "resource": ISSUER,
            "scopes": ["email", "openid"],
            "created_at": first,
            "updated_at": world.at(0),
        }),
        json!({
            "id": found[1]["id"],
            "client_id": client.id,
            "client_name": "Web",
            "resource": API,
            "resource_name": "API",
            "scopes": ["openid", "project:read"],
            "created_at": second,
            "updated_at": second,
        }),
    ];
    assert_eq!(found, expected);
}

#[test]
fn api_8_oap_7_the_list_has_pages() {
    let world = World::new();
    let client = world.client();
    let (_, visitor) = with_two(&world, &client, 2);
    let all = consents(&world, &visitor);
    let first = list(&world, &visitor, "?limit=1").body;
    assert_eq!(first["consents"], json!([all[0]]));
    let cursor = first["next_cursor"].as_str().unwrap();
    let second = list(&world, &visitor, &format!("?limit=1&cursor={cursor}")).body;
    assert_eq!(second, json!({"consents": [all[1]]}));
    assert!(
        list(&world, &visitor, "?limit=2")
            .body
            .get("next_cursor")
            .is_none()
    );
    for (query, field, code) in [
        ("?limit=0", "limit", "out_of_range"),
        ("?limit=201", "limit", "out_of_range"),
        ("?limit=x", "limit", "invalid"),
        ("?cursor=x", "cursor", "invalid"),
    ] {
        let answer = list(&world, &visitor, query);
        assert_eq!(answer.fields(), [(field, code)], "{query}");
    }
}

#[test]
fn oap_7_a_user_sees_and_removes_only_the_own_consents() {
    let world = World::new();
    let client = world.client();
    let (_, one) = with_two(&world, &client, 2);
    let (_, other) = with_two(&world, &client, 3);
    let (first, second) = (consents(&world, &one), consents(&world, &other));
    assert_eq!((first.len(), second.len()), (2, 2));
    assert!(first.iter().all(|consent| !second.contains(consent)));
    let id = second[0]["id"].as_str().unwrap();
    let before = world.consent_events().len();
    assert_eq!(remove(&world, &one, id).code(), NOT_FOUND);
    let unknown = client.id.as_str();
    assert_eq!(remove(&world, &one, unknown).code(), NOT_FOUND);
    let malformed = remove(&world, &one, "x");
    assert_eq!(malformed.code(), (400, "malformed_request"));
    assert_eq!(consents(&world, &one), first);
    assert_eq!(consents(&world, &other), second);
    assert_eq!(world.consent_events().len(), before);
}

#[test]
fn oap_7_the_consents_need_a_session_and_refuse_an_api_key() {
    let world = World::new();
    let client = world.client();
    let (user, visitor) = with_two(&world, &client, 2);
    let id = consents(&world, &visitor)[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let script = Visitor::with_key(&world, user);
    for (caller, expected) in [(Visitor::new(), UNAUTHENTICATED), (script, DENIED)] {
        assert_eq!(list(&world, &caller, "").code(), expected);
        assert_eq!(remove(&world, &caller, &id).code(), expected);
    }
    assert_eq!(consents(&world, &visitor).len(), 2);
}

/// A different client of the same administrator.
fn second_client(world: &World, first: &Client) -> Client {
    let body = with(confidential(), "scopes", json!(["openid"]));
    let (path, created) = first.admin.client(world, &body);
    Client {
        secret: String::new(),
        id: created["client"]["client_id"].as_str().unwrap().to_owned(),
        path,
        resource: first.resource.clone(),
        resource_path: first.resource_path.clone(),
        admin: world.session(first.admin.user, true),
    }
}

#[test]
fn oap_7_the_removal_ends_the_open_codes_of_this_consent_only() {
    let world = World::new();
    let client = world.client();
    let other_client = second_client(&world, &client);
    let user = world.user(2, &[]);
    let visitor = world.visitor(user);
    let removed = visitor.code(&world, &Params::new(&client));
    let stays = [
        visitor.code(&world, &for_resource(&client)),
        visitor.code(&world, &Params::new(&other_client)),
        world
            .visitor(world.user(3, &[]))
            .code(&world, &Params::new(&client)),
    ];
    let id = world.consent(user, &client, None).unwrap().id.to_string();
    let answer = remove(&world, &visitor, &id);
    assert_eq!((answer.status, answer.body), (204, Value::Null));
    assert_eq!(world.code(&removed), None);
    for code in &stays {
        assert!(world.code(code).is_some());
    }
    assert_eq!(world.consent(user, &client, None), None);
    assert_eq!(remove(&world, &visitor, &id).code(), NOT_FOUND);
    // The next request asks again, and the other consent stays.
    let next = visitor.start(&world, &Params::new(&client));
    assert_eq!(
        visitor.resume(&world, &next).status_text(),
        "consent_required"
    );
    let next = visitor.start(&world, &for_resource(&client));
    visitor.resume(&world, &next).code_of_redirect();
}

#[test]
fn oap_7_a_user_can_stop_the_offline_access_of_a_first_party_client() {
    let world = World::new();
    let client = world.client_with(|body| with(body, "consent_policy", json!("first_party")));
    let visitor = world.visitor(world.user(2, &[]));
    let params = Params::new(&client).set("scope", "openid offline_access");
    let id = visitor.start(&world, &params);
    let code = visitor.resume(&world, &id).code_of_redirect();
    let found = consents(&world, &visitor);
    assert_eq!(found[0]["scopes"], json!(["offline_access", "openid"]));
    let answer = remove(&world, &visitor, found[0]["id"].as_str().unwrap());
    assert_eq!(answer.status, 204);
    assert_eq!(world.code(&code), None);
}

#[test]
fn plt_2_oap_7_a_removal_emits_consent_revoked() {
    let world = World::new();
    let client = world.client();
    let (user, visitor) = with_two(&world, &client, 2);
    let count = world.consent_events().len();
    let found = consents(&world, &visitor);
    assert_eq!(
        remove(&world, &visitor, found[1]["id"].as_str().unwrap()).status,
        204
    );
    let events = world.consent_events();
    let payload = json!({
        "client_id": client.id,
        "resource_id": client.resource,
        "scopes": ["openid", "project:read"],
    });
    let expected = (String::from("consent_revoked"), payload);
    assert_eq!(events[count..], [expected]);
    let last = world.events.events().pop().unwrap();
    assert_eq!(last.subject, Some(user.into()));

    world.racing.fail_writes();
    let answer = remove(&world, &visitor, found[0]["id"].as_str().unwrap());
    assert_eq!(answer.code(), (500, "internal"));
    assert_eq!(world.consent_events().len(), count + 1);
}

#[test]
fn oap_7_the_removal_of_the_client_or_of_the_resource_removes_the_consent() {
    let world = World::new();
    let client = world.client();
    let (_, visitor) = with_two(&world, &client, 2);
    let gone = client.admin.delete(&world, &client.resource_path);
    assert_eq!(gone.status, 204);
    let found = consents(&world, &visitor);
    assert_eq!((found.len(), &found[0]["resource"]), (1, &json!(ISSUER)));
    assert_eq!(client.admin.delete(&world, &client.path).status, 204);
    assert_eq!(consents(&world, &visitor), [Value::Null; 0]);
}
