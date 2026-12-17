//! The routes of an organization: creation, read, change and deletion (ORG-1, ORG-4, ACC-1).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::sync::Arc;

use http::Method;
use pqauth_core::ports::BoxFuture;
use pqauth_organizations::{Creators, GlobalPermissions, GlobalPermissionsError, Permission};
use pqauth_testkit::fixtures;
use pqauth_types::{OrganizationId, Timestamp, UserId};
use serde_json::{Value, json};
use world::{CONFLICT, DENIED, NOT_FOUND, REAUTHENTICATE, TAKEN, World, organization_routes};

const ORGANIZATIONS: &str = "/v1/organizations";
const SLUG_CHECK: &str = "/v1/organizations/slug-check";

fn unknown() -> String {
    let id = OrganizationId::new(Timestamp::from_unix_micros(0).unwrap(), [9; 10]).unwrap();
    id.to_string()
}

#[test]
fn org_1_the_creator_gets_the_organization_and_is_the_first_owner() {
    let world = World::new();
    let ada = world.client(1);
    let body = json!({
        "name": "Example é", "slug": "example-1", "logo_url": "https://example.com/logo.png",
    });
    let created = ada.post(&world, ORGANIZATIONS, &body);
    assert_eq!(created.status, 200, "{created:?}");
    assert_eq!(created.body["name"], "Example é");
    assert_eq!(created.body["slug"], "example-1");
    assert_eq!(created.body["logo_url"], "https://example.com/logo.png");
    assert_eq!(created.body["roles"], json!(["owner"]));
    let org = created.body["id"].as_str().unwrap();
    let path = format!("{ORGANIZATIONS}/{org}");
    assert_eq!(ada.get(&world, &path).body, created.body);
    let list = ada.get(&world, ORGANIZATIONS);
    assert_eq!(list.body, json!({"items": [created.body]}));
    assert_eq!(world.roles(org, &ada), Some(vec![String::from("owner")]));
}

#[test]
fn org_1_a_user_who_is_not_a_member_gets_the_same_not_found_on_each_route() {
    let world = World::new();
    let (ada, eve) = (world.client(1), world.client(2));
    let org = ada.create(&world, "example");
    let existing = organization_routes(&org, &ada);
    let unknown = unknown();
    let deleted = ada.create(&world, "deleted");
    let path = format!("{ORGANIZATIONS}/{deleted}");
    assert_eq!(ada.delete(&world, &path).status, 204);
    for other in [unknown, deleted] {
        let other = organization_routes(&other, &ada);
        for ((method, path, body), (_, other, other_body)) in existing.iter().zip(other) {
            let first = eve.send(&world, method.clone(), path, body);
            assert_eq!(first.code(), NOT_FOUND, "{method} {path}");
            let mut second = eve.send(&world, method.clone(), &other, &other_body);
            // Only the identifier of the request is different.
            second.body["request_id"] = first.body["request_id"].clone();
            assert_eq!(first, second, "{method} {path}");
        }
    }
    assert_eq!(eve.get(&world, ORGANIZATIONS).body, json!({"items": []}));
}

#[test]
fn org_1_a_member_with_no_permission_gets_permission_denied_on_each_route() {
    let world = World::with(
        |config| {
            config.access = pqauth_organizations::AccessControl::builder()
                .resources(pqauth_organizations::ORGANIZATION_RESOURCES)
                .organization_roles()
                .role("guest", |r| r)
                .build()
                .unwrap();
        },
        |builder| builder,
    );
    let (ada, eve) = (world.client(1), world.client(2));
    let org = ada.create(&world, "example");
    world.join(&org, &eve, &["guest"]);
    for (method, path, body) in organization_routes(&org, &ada) {
        // Each member can read the organization, leave it, prefer it, and ask for a permission.
        let is_open = (method == Method::GET && path.ends_with(&org))
            || path.ends_with("/leave")
            || path.ends_with("/check")
            || path.ends_with("/session/organization");
        if is_open {
            continue;
        }
        let answer = eve.send(&world, method.clone(), &path, &body);
        assert_eq!(answer.code(), DENIED, "{method} {path}");
    }
    let own = world::member_path(&org, &eve);
    assert_eq!(eve.get(&world, &own).body["roles"], json!(["guest"]));
    let path = format!("{ORGANIZATIONS}/{org}");
    assert_eq!(eve.get(&world, &path).body["roles"], json!(["guest"]));
    assert_eq!(eve.leave(&world, &org).status, 204);
}

#[test]
fn org_1_each_route_needs_a_session() {
    let world = World::new();
    let ada = world.client(1);
    let org = ada.create(&world, "example");
    let mut routes = organization_routes(&org, &ada);
    routes.push((Method::GET, ORGANIZATIONS.to_owned(), json!({})));
    routes.push((
        Method::POST,
        ORGANIZATIONS.to_owned(),
        json!({"name": "N", "slug": "new-1"}),
    ));
    routes.push((
        Method::POST,
        SLUG_CHECK.to_owned(),
        json!({"slug": "new-1"}),
    ));
    let delete = (
        Method::DELETE,
        String::from("/v1/session/organization"),
        json!({}),
    );
    routes.push(delete);
    let mut anonymous = ada.clone();
    anonymous.secret = String::from("pqs_x");
    for (method, path, body) in routes {
        let answer = anonymous.send(&world, method.clone(), &path, &body);
        assert_eq!(answer.code(), (401, "unauthenticated"), "{method} {path}");
    }
}

#[test]
fn org_1_the_name_has_1_to_100_characters_and_no_control_character() {
    let world = World::with(|config| config.max_owned = 100, |builder| builder);
    let ada = world.client(1);
    let org = ada.create(&world, "example");
    let path = format!("{ORGANIZATIONS}/{org}");
    let change = |name: &str| ada.patch(&world, &path, &json!({ "name": name }));
    for (name, code) in [
        ("", "required"),
        ("  ", "required"),
        (&*"é".repeat(101), "too_long"),
        ("a\r\nBcc: x", "invalid"),
        ("a\u{85}b", "invalid"),
    ] {
        let create = json!({"name": name, "slug": "other"});
        let answer = ada.post(&world, ORGANIZATIONS, &create);
        assert_eq!(answer.field(), ("name", code), "{name:?}");
        assert_eq!(change(name).field(), ("name", code), "{name:?}");
    }
    let long = "é".repeat(100);
    assert_eq!(change(&long).body["name"], long);
}

#[test]
fn org_1_the_logo_uses_https_and_has_2048_characters_at_maximum() {
    let world = World::new();
    let ada = world.client(1);
    let org = ada.create(&world, "example");
    let path = format!("{ORGANIZATIONS}/{org}");
    let change = |logo: Value| ada.patch(&world, &path, &json!({ "logo_url": logo }));
    for logo in [
        "http://example.com/a.png",
        "//example.com/a.png",
        "javascript:alert(1)",
        "https://",
        "https:///a.png",
        "https://user@example.com/a.png",
        "https://example.com/a b.png",
        "https://example.com/\"onerror=x",
        "https://example.com/é.png",
        "",
    ] {
        let answer = change(json!(logo));
        assert_eq!(answer.field(), ("logo_url", "invalid"), "{logo:?}");
        let body = json!({"name": "N", "slug": "new-1", "logo_url": logo});
        let answer = ada.post(&world, ORGANIZATIONS, &body);
        assert_eq!(answer.field(), ("logo_url", "invalid"), "{logo:?}");
    }
    let logo = |len: usize| format!("{:a<len$}", "https://example.com/");
    let answer = change(json!(logo(2_049)));
    assert_eq!(answer.field(), ("logo_url", "too_long"));
    assert_eq!(change(json!(logo(2_048))).body["logo_url"], logo(2_048));
    // Null removes the logo, and the answer omits the field.
    assert_eq!(change(Value::Null).body.get("logo_url"), None);
}

#[test]
fn org_1_the_address_of_a_logo_must_have_a_host() {
    let world = World::new();
    let ada = world.client(1);
    let org = ada.create(&world, "example");
    let path = format!("{ORGANIZATIONS}/{org}");
    let change = |logo: &str| ada.patch(&world, &path, &json!({ "logo_url": logo }));
    for logo in [
        "https://:443/avatar",
        "https://[invalid/avatar",
        "https://[]/avatar",
        "https://[::1]a/avatar",
        "https://a[::1]/avatar",
    ] {
        assert_eq!(change(logo).field(), ("logo_url", "invalid"), "{logo}");
    }
    for logo in [
        "https://img.example.com/avatar",
        "https://img.example.com:8443/avatar",
        "https://[2001:db8::1]/avatar",
        "https://[2001:db8::1]:8443/avatar",
    ] {
        assert_eq!(change(logo).body["logo_url"], logo);
    }
}

#[test]
fn org_4_a_slug_has_3_to_48_lower_case_letters_digits_and_hyphens() {
    let world = World::new();
    let ada = world.client(1);
    let org = ada.create(&world, "example");
    let path = format!("{ORGANIZATIONS}/{org}");
    for slug in [
        "",
        "ab",
        "Example",
        "a b c",
        "exámple",
        "a_b",
        "a/b",
        &"a".repeat(49),
    ] {
        let body = json!({"name": "N", "slug": slug});
        let created = ada.post(&world, ORGANIZATIONS, &body);
        assert_eq!(created.field(), ("slug", "invalid"), "{slug}");
        let changed = ada.patch(&world, &path, &json!({ "slug": slug }));
        assert_eq!(changed.field(), ("slug", "invalid"), "{slug}");
        let checked = ada.post(&world, SLUG_CHECK, &json!({ "slug": slug }));
        assert_eq!(checked.field(), ("slug", "invalid"), "{slug}");
    }
    for slug in ["a-1", &"a".repeat(48)] {
        let changed = ada.patch(&world, &path, &json!({ "slug": slug }));
        assert_eq!(changed.body["slug"], slug);
    }
}

#[test]
fn org_4_the_first_and_the_last_character_of_a_slug_is_not_a_hyphen() {
    let world = World::new();
    let ada = world.client(1);
    let org = ada.create(&world, "example");
    let path = format!("{ORGANIZATIONS}/{org}");
    for slug in ["-ab", "ab-", "---"] {
        let body = json!({"name": "N", "slug": slug});
        let created = ada.post(&world, ORGANIZATIONS, &body);
        assert_eq!(created.field(), ("slug", "invalid"), "{slug}");
        let changed = ada.patch(&world, &path, &json!({ "slug": slug }));
        assert_eq!(changed.field(), ("slug", "invalid"), "{slug}");
        let checked = ada.post(&world, SLUG_CHECK, &json!({ "slug": slug }));
        assert_eq!(checked.field(), ("slug", "invalid"), "{slug}");
    }
    for slug in ["a--b", "1-2"] {
        let changed = ada.patch(&world, &path, &json!({ "slug": slug }));
        assert_eq!(changed.body["slug"], slug);
    }
}

#[test]
fn org_4_slug_check_tells_only_if_the_slug_is_free() {
    let world = World::new();
    let (ada, eve) = (world.client(1), world.client(2));
    let org = ada.create(&world, "example");
    let check = |slug: &str| eve.post(&world, SLUG_CHECK, &json!({ "slug": slug })).body;
    assert_eq!(check("example"), json!({"free": false}));
    assert_eq!(check("admin"), json!({"free": false}));
    assert_eq!(check("other"), json!({"free": true}));
    let path = format!("{ORGANIZATIONS}/{org}");
    assert_eq!(ada.delete(&world, &path).status, 204);
    assert_eq!(check("example"), json!({"free": false}));
}

#[test]
fn org_4_a_reserved_slug_and_a_slug_that_exists_are_refused() {
    let world = World::with(
        |config| config.reserved_slugs = vec![String::from("acme")],
        |builder| builder,
    );
    let (ada, eve) = (world.client(1), world.client(2));
    let org = ada.create(&world, "example");
    let other = eve.create(&world, "other");
    let create = |slug: &str| {
        let body = json!({"name": "N", "slug": slug});
        eve.post(&world, ORGANIZATIONS, &body)
    };
    let path = format!("{ORGANIZATIONS}/{other}");
    let change = |slug: &str| eve.patch(&world, &path, &json!({ "slug": slug }));
    assert_eq!(create("acme").field(), ("slug", "reserved"));
    assert_eq!(change("acme").field(), ("slug", "reserved"));
    assert_eq!(create("example").code(), TAKEN);
    assert_eq!(change("example").code(), TAKEN);
    // ORG-4: the slug of a deleted organization stays reserved until the purge.
    let deleted = ada.delete(&world, &format!("{ORGANIZATIONS}/{org}"));
    assert_eq!(deleted.status, 204);
    assert_eq!(create("example").code(), TAKEN);
    assert_eq!(change("example").code(), TAKEN);
    // The list of the configuration replaces the default list.
    assert_eq!(create("admin").status, 200);
}

#[test]
fn org_4_by_default_only_a_user_with_a_verified_address_creates_an_organization() {
    let world = World::new();
    let unverified = world.client_with(1, false);
    let body = json!({"name": "N", "slug": "example"});
    let refused = unverified.post(&world, ORGANIZATIONS, &body);
    assert_eq!(refused.code(), (403, "email_not_verified"));
    let open = World::with(
        |config| config.creators = Creators::AnyUser,
        |builder| builder,
    );
    let unverified = open.client_with(1, false);
    assert_eq!(unverified.post(&open, ORGANIZATIONS, &body).status, 200);
}

/// The users with the global permission `organization:create`: only the user 1.
struct Permissions {
    answers: bool,
}

impl GlobalPermissions for Permissions {
    fn has_permission<'a>(
        &'a self,
        user: UserId,
        permission: &'a Permission,
    ) -> BoxFuture<'a, Result<bool, GlobalPermissionsError>> {
        let permitted = user == fixtures::user_id(1);
        let is_create = permission.to_string() == "organization:create";
        let answer = if self.answers && is_create {
            Ok(permitted)
        } else {
            Err(GlobalPermissionsError)
        };
        Box::pin(async move { answer })
    }
}

#[test]
fn org_4_the_application_can_ask_for_a_global_permission_to_create_an_organization() {
    let world = |answers| {
        let source = Arc::new(Permissions { answers });
        let permission = "organization:create".parse().unwrap();
        World::with(
            |config| config.creators = Creators::WithPermission { permission, source },
            |builder| builder,
        )
    };
    let body = json!({"name": "N", "slug": "example"});
    let first = world(true);
    let refused = first.client(2).post(&first, ORGANIZATIONS, &body);
    assert_eq!(refused.code(), DENIED);
    assert_eq!(
        first.client(1).post(&first, ORGANIZATIONS, &body).status,
        200
    );
    // A callback that fails refuses the request.
    let second = world(false);
    let failed = second.client(1).post(&second, ORGANIZATIONS, &body);
    assert_eq!(failed.code(), (503, "unavailable"));
}

#[test]
fn org_4_a_user_owns_5_organizations_at_maximum_and_a_transfer_can_pass_it() {
    let world = World::new();
    let (ada, bob) = (world.client(1), world.client(2));
    let orgs: Vec<_> = (0..5)
        .map(|n| ada.create(&world, &format!("slug-{n}")))
        .collect();
    let body = json!({"name": "N", "slug": "slug-5"});
    let refused = ada.post(&world, ORGANIZATIONS, &body);
    assert_eq!(refused.code(), CONFLICT);
    // A different owner gives the role owner of one more organization.
    let sixth = bob.create(&world, "sixth");
    world.join(&sixth, &ada, &["member"]);
    assert_eq!(bob.set_roles(&world, &sixth, &ada, &["owner"]).status, 200);
    assert_eq!(ada.leave(&world, &sixth).status, 204);
    // A deleted organization does not count.
    let path = format!("{ORGANIZATIONS}/{}", orgs[0]);
    assert_eq!(ada.delete(&world, &path).status, 204);
    assert_eq!(ada.post(&world, ORGANIZATIONS, &body).status, 200);
}

#[test]
fn org_1_a_change_needs_organization_update_and_writes_only_its_fields() {
    let world = World::new();
    let (ada, bob, eve) = (world.client(1), world.client(2), world.client(3));
    let org = ada.create(&world, "example");
    world.join(&org, &bob, &["admin"]);
    world.join(&org, &eve, &["member"]);
    let path = format!("{ORGANIZATIONS}/{org}");
    world.advance(10);
    // The permission comes before a problem of a field.
    let refused = eve.patch(&world, &path, &json!({"name": ""}));
    assert_eq!(refused.code(), DENIED);
    let changed = bob.patch(&world, &path, &json!({"name": "New"}));
    assert_eq!(changed.status, 200);
    assert_eq!(changed.body["name"], "New");
    assert_eq!(changed.body["slug"], "example");
    assert_ne!(changed.body["updated_at"], changed.body["created_at"]);
    let count = world.organization_events().len();
    let same = bob.patch(&world, &path, &json!({}));
    assert_eq!(same.body, changed.body);
    // A null name is not a value (API-2).
    let null = bob.patch(&world, &path, &json!({"name": null}));
    assert_eq!(null.code(), (422, "validation_failed"));
    assert_eq!(world.organization_events().len(), count);
}

#[test]
fn org_1_a_change_to_the_same_values_writes_nothing_and_emits_no_event() {
    let world = World::new();
    let ada = world.client(1);
    let logo = "https://example.com/logo.png";
    let body = json!({"name": "Example", "slug": "example", "logo_url": logo});
    let created = ada.post(&world, ORGANIZATIONS, &body);
    let path = format!("{ORGANIZATIONS}/{}", created.body["id"].as_str().unwrap());
    let count = world.organization_events().len();
    world.advance(10);
    for same in [
        body.clone(),
        json!({"name": "Example"}),
        json!({"slug": "example"}),
        json!({"logo_url": logo}),
    ] {
        let answer = ada.patch(&world, &path, &same);
        assert_eq!(answer.body, created.body, "{same}");
    }
    assert_eq!(world.organization_events().len(), count);
    // One different value is a change, and the other values stay.
    let changed = ada.patch(&world, &path, &json!({"name": "New", "slug": "example"}));
    assert_eq!(changed.body["name"], "New");
    assert_eq!(changed.body["slug"], "example");
    assert_ne!(changed.body["updated_at"], created.body["updated_at"]);
    assert_eq!(world.organization_events().len(), count + 1);
    let cleared = ada.patch(&world, &path, &json!({ "logo_url": null }));
    assert_eq!(world.organization_events().len(), count + 2);
    // An organization with no logo has the value null for the logo.
    world.advance(10);
    let same = ada.patch(&world, &path, &json!({ "logo_url": null }));
    assert_eq!(same.body, cleared.body);
    assert_eq!(world.organization_events().len(), count + 2);
}

#[test]
fn org_4_the_deletion_needs_organization_delete_and_a_fresh_session() {
    let world = World::new();
    let (ada, bob) = (world.client(1), world.client(2));
    let org = ada.create(&world, "example");
    world.join(&org, &bob, &["admin"]);
    let path = format!("{ORGANIZATIONS}/{org}");
    // The default role admin does not have organization:delete.
    assert_eq!(bob.delete(&world, &path).code(), DENIED);
    world.advance(world::DAY);
    assert_eq!(ada.delete(&world, &path).code(), REAUTHENTICATE);
    let ada = world.session(ada.user, 1);
    assert_eq!(ada.delete(&world, &path).status, 204);
    assert_eq!(ada.get(&world, &path).code(), NOT_FOUND);
    assert_eq!(ada.delete(&world, &path).code(), NOT_FOUND);
}

#[test]
fn org_4_a_caller_who_loses_the_role_before_the_write_cannot_change_or_delete() {
    for path_is_delete in [false, true] {
        let world = World::new();
        let (ada, bob) = (world.client(1), world.client(2));
        let org = ada.create(&world, "example");
        world.join(&org, &bob, &["owner"]);
        let (id, user) = (org.parse().unwrap(), bob.user);
        world.before_write(move |store| store.replace_roles(id, user, &["member"]));
        let path = format!("{ORGANIZATIONS}/{org}");
        let answer = if path_is_delete {
            bob.delete(&world, &path)
        } else {
            bob.patch(&world, &path, &json!({"name": "New"}))
        };
        assert_eq!(answer.code(), DENIED);
        assert_eq!(ada.get(&world, &path).body["name"], "Example");
    }
}

#[test]
fn acc_1_permissions_check_shows_the_permissions_of_the_caller() {
    let world = World::new();
    let (ada, bob) = (world.client(1), world.client(2));
    let org = ada.create(&world, "example");
    world.join(&org, &bob, &["admin", "member"]);
    let path = format!("{ORGANIZATIONS}/{org}/permissions/check");
    let check = |body: &Value| bob.post(&world, &path, &json!({ "permissions": body }));
    assert_eq!(
        check(&json!([
            "organization:delete",
            "member:read",
            "api_key:create",
            "member:read"
        ]))
        .body,
        json!({"allowed": false, "granted": ["api_key:create", "member:read"]})
    );
    assert_eq!(
        check(&json!(["member:read"])).body,
        json!({"allowed": true, "granted": ["member:read"]})
    );
    // A permission that no role has is not granted.
    assert_eq!(
        check(&json!(["project:read"])).body,
        json!({"allowed": false, "granted": []})
    );
    assert_eq!(check(&json!([])).field(), ("permissions", "required"));
    assert_eq!(
        check(&json!(["member"])).field(),
        ("permissions", "invalid")
    );
    let many = vec!["member:read"; 101];
    assert_eq!(check(&json!(many)).field(), ("permissions", "too_many"));
}

#[test]
fn api_8_the_organizations_come_in_pages() {
    let world = World::new();
    let ada = world.client(1);
    let mut created = Vec::new();
    for n in 0..5 {
        created.push(ada.create(&world, &format!("slug-{n}")));
        world.advance(1);
    }
    let ids = |body: &Value| -> Vec<String> {
        let items = body["items"].as_array().unwrap().iter();
        items
            .map(|item| item["id"].as_str().unwrap().to_owned())
            .collect()
    };
    let mut pages = Vec::new();
    let mut query = String::from("?limit=2");
    loop {
        let page = ada.get(&world, &format!("{ORGANIZATIONS}{query}")).body;
        pages.push(ids(&page));
        let Some(cursor) = page["next_cursor"].as_str() else {
            break;
        };
        query = format!("?limit=2&cursor={cursor}");
    }
    assert_eq!(pages, [&created[..2], &created[2..4], &created[4..]]);
    let problem = |query: &str| {
        let answer = ada.get(&world, &format!("{ORGANIZATIONS}?{query}"));
        let (field, code) = answer.field();
        (field.to_owned(), code.to_owned())
    };
    let expected = |field: &str, code: &str| (field.to_owned(), code.to_owned());
    for limit in ["0", "201"] {
        let found = problem(&format!("limit={limit}"));
        assert_eq!(found, expected("limit", "out_of_range"));
    }
    assert_eq!(problem("limit=x"), expected("limit", "invalid"));
    assert_eq!(problem("cursor=x"), expected("cursor", "invalid"));
    let all = ada.get(&world, &format!("{ORGANIZATIONS}?limit=200"));
    assert_eq!(ids(&all.body), created);
}

#[test]
fn api_2_a_malformed_identifier_gives_malformed_request() {
    let world = World::new();
    let ada = world.client(1);
    let org = ada.create(&world, "example");
    let malformed = (400, "malformed_request");
    for path in ["/x", "/x/members", &format!("/{org}/members/x")] {
        let answer = ada.get(&world, &format!("{ORGANIZATIONS}{path}"));
        assert_eq!(answer.code(), malformed);
    }
}
