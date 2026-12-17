//! The resources through HTTP: the values, the changes and the events (OAP-11, OAP-2, API-8,
//! PLT-2).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use pqauth_core::AuthError;
use pqauth_core::events::Actor;
use pqauth_oauth_provider::store::{OAuthProviderStore as _, StoredResource, Written};
use pqauth_oauth_provider::{
    AuthOAuthProvider as _, ResourceCreation, ResourceOutput, TokenFormat,
};
use pqauth_testkit::now_or_never;
use pqauth_types::{OAuthResourceId, Timestamp};
use serde_json::{Value, json};
use world::{Browser, CONFLICT, ISSUER, NOT_FOUND, RESOURCES, World, confidential, with};

const API: &str = "https://api.example.com/v1";

fn world() -> (World, Browser) {
    let world = World::new();
    let admin = world.administrator(1, &["admin"]);
    (world, admin)
}

fn body() -> Value {
    json!({"identifier": API, "name": "API"})
}

/// Examines that the creation of `body` gives one field error and writes nothing.
fn refused(world: &World, admin: &Browser, body: &Value, expected: (&str, &str)) {
    let writes = world.racing.writes();
    let answer = admin.post(world, RESOURCES, body);
    assert_eq!(answer.fields(), [expected], "{body}");
    assert_eq!(world.racing.writes(), writes, "{body}");
}

#[test]
fn oap_11_a_new_resource_has_its_values_and_the_default_format_jwt() {
    let (world, admin) = world();
    let (path, id) = admin.resource(&world, API);
    let expected = json!({
        "id": id,
        "identifier": API,
        "name": "API",
        "scopes": [],
        "token_format": "jwt",
        "created_at": world.at(0),
        "updated_at": world.at(0),
    });
    assert_eq!(admin.get(&world, &path).body, expected);
    let full = json!({
        "identifier": "http://localhost:8080/mcp",
        "name": "MCP",
        "scopes": ["b", "a", "b"],
        "token_format": "opaque",
        "token_lifetime": 86_400,
    });
    let answer = admin.post(&world, RESOURCES, &full).body;
    assert_eq!(answer["scopes"], json!(["a", "b"]));
    assert_eq!(answer["token_format"], "opaque");
    assert_eq!(answer["token_lifetime"], 86_400);
}

#[test]
fn oap_11_the_identifier_is_an_https_uri_with_no_fragment() {
    let (world, admin) = world();
    for identifier in [
        "",
        "api",
        "/v1",
        "http://api.example.com",
        "http://localhost.example.com",
        "https://api.example.com/v1#x",
        "https://user@api.example.com",
        "https://API.example.com",
        "com.example.app:/api",
        "urn:example:api",
    ] {
        let body = with(body(), "identifier", json!(identifier));
        refused(&world, &admin, &body, ("identifier", "invalid"));
    }
    let long = format!("{API}{}", "a".repeat(2_048));
    let long = with(body(), "identifier", json!(long));
    refused(&world, &admin, &long, ("identifier", "too_long"));
    for identifier in ["http://127.0.0.1:9", "http://[::1]/", "http://localhost"] {
        admin.resource(&world, identifier);
    }
}

#[test]
fn oap_11_a_resource_cannot_have_the_identifier_of_the_issuer() {
    let (world, admin) = world();
    let issuer = with(body(), "identifier", json!(ISSUER));
    refused(&world, &admin, &issuer, ("identifier", "reserved"));
    // The comparison is exact.
    admin.resource(&world, &format!("{ISSUER}/api"));
}

#[test]
fn oap_11_two_resources_cannot_have_the_same_identifier() {
    let (world, admin) = world();
    admin.resource(&world, API);
    let answer = admin.post(&world, RESOURCES, &body());
    assert_eq!(answer.code(), (409, "already_exists"));
    assert_eq!(world.provider_events().len(), 1);
    admin.resource(&world, &format!("{API}/"));
}

#[test]
fn oap_11_a_resource_cannot_define_a_scope_of_the_provider() {
    let (world, admin) = world();
    for scope in ["openid", "profile", "email", "offline_access"] {
        let body = with(body(), "scopes", json!(["project:read", scope]));
        refused(&world, &admin, &body, ("scopes", "reserved"));
    }
    let near = json!(["Openid", "emails", "email:read"]);
    let answer = admin.post(&world, RESOURCES, &with(body(), "scopes", near));
    assert_eq!(answer.status, 200, "{answer:?}");
}

#[test]
fn oap_11_the_name_the_scopes_and_the_format_of_a_resource_obey_the_rules() {
    let (world, admin) = world();
    let many: Vec<String> = (0..101).map(|n| format!("s{n}")).collect();
    for (field, value, code) in [
        ("name", json!(" "), "required"),
        ("name", json!("a".repeat(101)), "too_long"),
        ("name", json!("a\u{7}"), "invalid"),
        ("scopes", json!(["a b"]), "invalid"),
        ("scopes", json!(["a".repeat(129)]), "too_long"),
        ("scopes", json!(many), "too_many"),
        ("token_format", json!("JWT"), "invalid"),
    ] {
        refused(&world, &admin, &with(body(), field, value), (field, code));
    }
    let full = with(body(), "scopes", json!(many[..100]));
    assert_eq!(admin.post(&world, RESOURCES, &full).status, 200);
}

#[test]
fn oap_2_the_life_of_a_token_of_a_resource_obeys_the_limits_of_its_format() {
    let (world, admin) = world();
    for (format, max) in [("jwt", 3_600), ("opaque", 86_400)] {
        let body = with(body(), "token_format", json!(format));
        for life in [0, 59, max + 1, 1_u64 << 40] {
            let body = with(body.clone(), "token_lifetime", json!(life));
            refused(&world, &admin, &body, ("token_lifetime", "out_of_range"));
        }
        for life in [60, max] {
            let identifier = json!(format!("{API}/{format}/{life}"));
            let body = with(body.clone(), "identifier", identifier);
            let body = with(body, "token_lifetime", json!(life));
            let answer = admin.post(&world, RESOURCES, &body);
            assert_eq!(answer.body["token_lifetime"], life);
        }
    }
}

#[test]
fn oap_11_an_update_changes_each_value_but_not_the_identifier() {
    let (world, admin) = world();
    let (path, _) = admin.resource(&world, API);
    let before = admin.get(&world, &path).body;
    world.advance(5);
    let change = json!({
        "identifier": API,
        "name": "New",
        "scopes": ["a"],
        "token_format": "opaque",
        "token_lifetime": 7_200,
    });
    let answer = admin.patch(&world, &path, &change);
    assert_eq!(answer.status, 200, "{answer:?}");
    let mut expected = change.clone();
    expected["id"] = before["id"].clone();
    expected["created_at"] = before["created_at"].clone();
    expected["updated_at"] = json!(world.at(0));
    assert_eq!(answer.body, expected);
    assert_eq!(admin.get(&world, &path).body, expected);
    let other = json!({"identifier": "https://other.example.com"});
    let answer = admin.patch(&world, &path, &other);
    assert_eq!(answer.fields(), [("identifier", "not_permitted")]);
    // The rules apply to the merged values.
    let jwt = admin.patch(&world, &path, &json!({"token_format": "jwt"}));
    assert_eq!(jwt.fields(), [("token_lifetime", "out_of_range")]);
    let null = admin.patch(&world, &path, &json!({"token_lifetime": null}));
    assert_eq!(null.body.get("token_lifetime"), None);
    for field in ["identifier", "name", "scopes", "token_format"] {
        let answer = admin.patch(&world, &path, &json!({field: null}));
        assert_eq!(answer.code(), (422, "validation_failed"), "{field}");
    }
}

#[test]
fn oap_11_a_change_of_a_resource_that_changes_nothing_writes_nothing() {
    let (world, admin) = world();
    let (path, _) = admin.resource(&world, API);
    let before = admin.get(&world, &path).body;
    let writes = world.racing.writes();
    world.advance(5);
    for change in [json!({}), before.clone(), json!({"token_lifetime": null})] {
        assert_eq!(admin.patch(&world, &path, &change).body, before);
    }
    assert_eq!(world.racing.writes(), writes);
    assert_eq!(world.provider_events().len(), 1);
}

#[test]
fn oap_11_plt_2_each_action_on_a_resource_emits_its_event() {
    let (world, admin) = world();
    let (path, id) = admin.resource(&world, API);
    let event = |fields: Value| json!({"resource_id": id, "fields": fields});
    assert_eq!(
        world.last_event(),
        json!({"oauth_resource_created": event(json!([]))})
    );
    let change =
        json!({"name": "New", "scopes": ["a"], "token_format": "opaque", "token_lifetime": 60});
    assert_eq!(admin.patch(&world, &path, &change).status, 200);
    let fields = json!(["name", "scopes", "token_format", "token_lifetime"]);
    assert_eq!(
        world.last_event(),
        json!({"oauth_resource_changed": event(fields)})
    );
    assert_eq!(admin.delete(&world, &path).status, 204);
    assert_eq!(
        world.last_event(),
        json!({"oauth_resource_deleted": event(json!([]))})
    );
    for event in world.provider_events() {
        assert_eq!(event.actor, Actor::Administrator(admin.user));
        assert_eq!(event.subject, None);
    }
}

#[test]
fn oap_11_an_action_on_a_resource_that_fails_emits_no_event() {
    let (world, admin) = world();
    let (path, _) = admin.resource(&world, API);
    world.racing.fail_writes();
    let other = with(body(), "identifier", json!("https://other.example.com"));
    for answer in [
        admin.post(&world, RESOURCES, &other),
        admin.patch(&world, &path, &json!({"name": "New"})),
        admin.delete(&world, &path),
    ] {
        assert!(answer.status >= 500, "{answer:?}");
    }
    assert_eq!(world.provider_events().len(), 1);
}

#[test]
fn oap_11_two_updates_of_a_resource_at_the_same_time_lose_no_change() {
    let (world, admin) = world();
    let (path, id) = admin.resource(&world, API);
    let id = id.parse().unwrap();
    let add_scope = move |store: &pqauth_testkit::MemoryStore| {
        let seen = now_or_never(store.find_resource(id)).unwrap();
        let seen = seen.unwrap().unwrap();
        let mut new = seen.clone();
        new.scopes.push(format!("s{}", new.scopes.len()));
        let micros = new.updated_at.unix_micros() + 1;
        new.updated_at = Timestamp::from_unix_micros(micros).unwrap();
        let written = now_or_never(store.update_resource(&seen, &new)).unwrap();
        assert_eq!(written, Ok(Written::Done));
    };
    let mut first = true;
    world.racing.before_write(move |store| {
        if std::mem::take(&mut first) {
            add_scope(store);
        }
    });
    let answer = admin.patch(&world, &path, &json!({"name": "New"}));
    assert_eq!(answer.body["name"], "New");
    assert_eq!(answer.body["scopes"], json!(["s0"]));
    // After three different changes, the request stops.
    world.racing.before_write(add_scope);
    let answer = admin.patch(&world, &path, &json!({"name": "Newer"}));
    assert_eq!(answer.code(), CONFLICT);
}

#[test]
fn oap_11_the_removal_of_a_resource_removes_its_link_to_each_client() {
    let (world, admin) = world();
    let (path, id) = admin.resource(&world, API);
    let (_, other) = admin.resource(&world, "https://other.example.com");
    let body = with(confidential(), "resources", json!([id, other]));
    let (client, _) = admin.client(&world, &body);
    assert_eq!(admin.delete(&world, &path).status, 204);
    assert_eq!(admin.get(&world, &path).code(), NOT_FOUND);
    assert_eq!(admin.delete(&world, &path).code(), NOT_FOUND);
    let answer = admin.patch(&world, &path, &json!({"name": "New"}));
    assert_eq!(answer.code(), NOT_FOUND);
    let client = admin.get(&world, &client).body;
    assert_eq!(client["resources"], json!([other]));
}

#[test]
fn api_8_the_list_gives_each_resource_one_time_across_pages() {
    let (world, admin) = world();
    let mut all = Vec::new();
    for n in 0..3 {
        let (_, id) = admin.resource(&world, &format!("{API}/{n}"));
        all.push(json!(id));
        world.advance(1);
    }
    let first = admin.get(&world, &format!("{RESOURCES}?limit=2")).body;
    let cursor = first["next_cursor"].as_str().unwrap();
    let path = format!("{RESOURCES}?limit=2&cursor={cursor}");
    let second = admin.get(&world, &path).body;
    assert_eq!(second.get("next_cursor"), None);
    let pages = [first, second];
    let rows = pages
        .iter()
        .flat_map(|page| page["resources"].as_array().unwrap());
    let found: Vec<Value> = rows.map(|row| row["id"].clone()).collect();
    assert_eq!(found, all);
    let answer = admin.get(&world, &format!("{RESOURCES}?limit=0"));
    assert_eq!(answer.fields(), [("limit", "out_of_range")]);
}

/// The resource of an MCP server, as the application declares it.
fn mcp() -> ResourceCreation {
    let mut resource = ResourceCreation::new(API, "Notes");
    resource.scopes = vec![String::from("b"), String::from("a")];
    resource.token_lifetime = Some(600);
    resource
}

fn declare(world: &World, resource: &ResourceCreation) -> Result<ResourceOutput, AuthError> {
    now_or_never(world.auth.oauth_provider().declare_resource(resource)).unwrap()
}

/// Gives the name of each event of a resource, with its changed fields.
fn events(world: &World) -> Vec<(String, Value)> {
    let events = world.provider_events().into_iter().map(|event| {
        assert_eq!(event.actor, Actor::System);
        let kind = serde_json::to_value(&event.kind).unwrap();
        let (name, change) = kind.as_object().unwrap().iter().next().unwrap();
        (name.clone(), change["fields"].clone())
    });
    events.collect()
}

#[test]
fn oap_15_a_declaration_creates_the_resource_that_does_not_exist() {
    let world = World::new();
    let declared = declare(&world, &mcp()).unwrap();
    assert_eq!(declared.identifier, API);
    assert_eq!(declared.scopes, ["a", "b"]);
    assert_eq!(declared.token_lifetime, Some(600));
    let id = declared.id;
    let found = now_or_never(world.auth.oauth_provider().resource(id)).unwrap();
    assert_eq!(found.unwrap(), declared);
    assert_eq!(
        events(&world),
        [("oauth_resource_created".into(), json!([]))]
    );
}

#[test]
fn oap_15_a_declaration_that_changes_nothing_writes_nothing_and_emits_no_event() {
    let world = World::new();
    let first = declare(&world, &mcp()).unwrap();
    let writes = world.racing.writes();
    world.advance(60);
    let mut same = mcp();
    same.scopes = ["a", "b", "a"].map(String::from).to_vec();
    assert_eq!(declare(&world, &same).unwrap(), first);
    assert_eq!(world.racing.writes(), writes);
    assert_eq!(events(&world).len(), 1);
}

#[test]
fn oap_15_a_declaration_changes_only_the_values_that_are_different() {
    let world = World::new();
    let first = declare(&world, &mcp()).unwrap();
    world.advance(60);
    let mut new = mcp();
    new.name = String::from("New notes");
    // The declaration has all the values. Thus no life clears the life.
    new.token_lifetime = None;
    let changed = declare(&world, &new).unwrap();
    assert_eq!(
        (changed.id, changed.created_at),
        (first.id, first.created_at)
    );
    assert_eq!(changed.name, "New notes");
    assert_eq!(changed.token_lifetime, None);
    assert_eq!(changed.updated_at, world.at(0));
    let fields = json!(["name", "token_lifetime"]);
    assert_eq!(events(&world)[1], ("oauth_resource_changed".into(), fields));
    new.scopes = Vec::new();
    new.token_format = TokenFormat::Opaque;
    let changed = declare(&world, &new).unwrap();
    assert_eq!(changed.scopes, Vec::<String>::new());
    assert_eq!(changed.token_format, TokenFormat::Opaque);
    let fields = json!(["scopes", "token_format"]);
    assert_eq!(events(&world)[2], ("oauth_resource_changed".into(), fields));
}

#[test]
fn oap_15_a_declaration_obeys_the_rules_for_a_resource() {
    let world = World::new();
    let error = |resource: &ResourceCreation| {
        let error = declare(&world, resource).unwrap_err();
        let fields = error
            .fields()
            .iter()
            .map(|e| format!("{} {}", e.field(), e.code()));
        fields.collect::<Vec<_>>()
    };
    for (identifier, code) in [
        ("http://api.example.com", "invalid"),
        ("\0", "invalid"),
        (ISSUER, "reserved"),
    ] {
        let resource = ResourceCreation::new(identifier, "Notes");
        assert_eq!(error(&resource), [format!("identifier {code}")]);
    }
    // The rules are the same for a new resource and for a resource that exists.
    for _ in 0..2 {
        let mut resource = mcp();
        resource.name = String::new();
        resource.scopes = vec![String::from("openid")];
        resource.token_lifetime = Some(1);
        let expected = [
            "name required",
            "scopes reserved",
            "token_lifetime out_of_range",
        ];
        assert_eq!(error(&resource), expected);
        declare(&world, &mcp()).unwrap();
    }
    assert_eq!(events(&world).len(), 1);
}

#[test]
fn oap_15_two_declarations_at_the_same_time_give_one_resource() {
    // The other instance creates the resource after the read of this instance.
    let world = World::new();
    let other = stored(&world, "Notes");
    let mut first = true;
    let row = other.clone();
    world.racing.before_write(move |store| {
        if std::mem::take(&mut first) {
            let created = now_or_never(store.create_resource(&row)).unwrap();
            assert_eq!(created, Ok(true));
        }
    });
    let declared = declare(&world, &mcp()).unwrap();
    assert_eq!(declared.id, other.id);
    // The other instance emits the event.
    assert_eq!(events(&world), []);
    let list = now_or_never(world.ports.store.list_resources(None, 9)).unwrap();
    assert_eq!(list.unwrap(), [other]);

    // The other instance has an older declaration. The last one applies.
    let world = World::new();
    let other = stored(&world, "Old notes");
    world.racing.before_write(move |store| {
        let _ = now_or_never(store.create_resource(&other)).unwrap();
    });
    assert_eq!(declare(&world, &mcp()).unwrap().name, "Notes");
    let expected = ("oauth_resource_changed".into(), json!(["name"]));
    assert_eq!(events(&world), [expected]);
}

/// The row that the declaration [`mcp`] with the name `name` makes on a different instance.
fn stored(world: &World, name: &str) -> StoredResource {
    StoredResource {
        id: OAuthResourceId::new(world.at(0), [7; 10]).unwrap(),
        identifier: API.into(),
        name: name.into(),
        token_format: TokenFormat::Jwt,
        token_lifetime: Some(600),
        scopes: vec![String::from("a"), String::from("b")],
        created_at: world.at(0),
        updated_at: world.at(0),
    }
}

#[test]
fn oap_15_a_declaration_creates_a_resource_that_is_deleted_at_the_same_time() {
    let world = World::new();
    let id = declare(&world, &mcp()).unwrap().id;
    let mut first = true;
    world.racing.before_write(move |store| {
        if std::mem::take(&mut first) {
            let deleted = now_or_never(store.delete_resource(id)).unwrap();
            assert_eq!(deleted, Ok(true));
        }
    });
    let mut new = mcp();
    new.name = String::from("New notes");
    let declared = declare(&world, &new).unwrap();
    assert_ne!(declared.id, id);
    assert_eq!(declared.name, "New notes");
}

#[test]
fn oap_15_a_declaration_stops_if_different_changes_never_end() {
    let world = World::new();
    let id = declare(&world, &mcp()).unwrap().id;
    let mut row = None;
    // Each write finds that a different request deleted the resource or created it.
    world.racing.before_write(move |store| match row.take() {
        None => {
            row = now_or_never(store.find_resource_by_identifier(API))
                .unwrap()
                .unwrap();
            let id = row.as_ref().map_or(id, |row: &StoredResource| row.id);
            now_or_never(store.delete_resource(id)).unwrap().unwrap();
        }
        Some(old) => {
            now_or_never(store.create_resource(&old)).unwrap().unwrap();
        }
    });
    let mut new = mcp();
    new.name = String::from("New notes");
    let error = declare(&world, &new).unwrap_err();
    assert_eq!(error.code(), pqauth_core::ErrorCode::Conflict);
}

#[test]
fn oap_15_a_declaration_never_changes_a_row_with_the_identifier_of_the_issuer() {
    // The application changed its mount point after the creation of the resource.
    let world = World::new();
    let api = "https://app.example/api";
    declare(&world, &ResourceCreation::new(api, "Notes")).unwrap();
    let world = World::on(world.ports.clone(), |parts| {
        parts.tokens.mount = String::from("/api");
    });
    let error = declare(&world, &ResourceCreation::new(api, "New")).unwrap_err();
    assert_eq!(error.fields()[0].code(), "reserved");
    assert_eq!(world.racing.writes(), 0);
}
