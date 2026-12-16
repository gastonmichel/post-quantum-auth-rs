//! The user list, one user, the changes of a user and the global roles (ADM-1, API-8, PLT-2).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use http::Method;
use pqauth_admin::store::{AdminStore as _, Target, UserUpdate, Written};
use pqauth_core::events::{Actor, EventKind, Principal};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::user::User;
use pqauth_testkit::{MemoryStore, fixtures, now_or_never};
use pqauth_types::{Email, Timestamp, UserId};
use serde_json::{Value, json};
use world::{Browser, CONFLICT, DENIED, DONE, NOT_FOUND, Proof, REASON, World, give, user_path};

/// The administrator 1 with each permission, the support user 2, and the user 3.
fn team() -> (World, Browser, Browser, UserId) {
    let world = World::new();
    let admin = world.administrator(1, &["admin"]);
    let support = world.administrator(2, &["support"]);
    let user = world.user(3);
    (world, admin, support, user)
}

fn ids(answer: &Value) -> Vec<String> {
    let items = answer["items"].as_array().unwrap().iter();
    items
        .map(|item| item["id"].as_str().unwrap().to_owned())
        .collect()
}

/// Reads each page of the list with `query`, and gives the identifiers of each page.
fn pages(world: &World, browser: &mut Browser, query: &str) -> Vec<Vec<String>> {
    let mut found = Vec::new();
    let mut cursor = String::new();
    loop {
        let answer = browser.get(world, &format!("/v1/admin/users?{query}{cursor}"));
        assert_eq!(answer.status, 200, "{answer:?}");
        found.push(ids(&answer.body));
        match answer.body.get("next_cursor") {
            Some(next) => cursor = format!("&cursor={}", next.as_str().unwrap()),
            None => return found,
        }
        assert!(found.len() < 100, "the cursor does not end");
    }
}

fn count(world: &World, browser: &mut Browser, query: &str) -> u64 {
    let answer = browser.get(world, &format!("/v1/admin/users/count?{query}"));
    assert_eq!(answer.status, 200, "{answer:?}");
    answer.body["count"].as_u64().unwrap()
}

fn users(numbers: &[u8]) -> Vec<String> {
    let users = numbers.iter().map(|n| fixtures::user_id(*n).to_string());
    users.collect()
}

#[test]
fn adm_1_each_filter_of_the_list_is_also_a_filter_of_the_count() {
    let (world, mut admin, _, _) = team();
    let (four, five) = (world.user(4), world.user(5));
    world.ban(four, None);
    world.delete(five);
    for (query, expected) in [
        ("", &[1, 2, 3, 4][..]),
        ("email=user3", &[3]),
        ("email=USER", &[1, 2, 3, 4]),
        ("email=ser3", &[]),
        ("role=admin", &[1]),
        ("role=support", &[2]),
        ("role=unknown", &[]),
        ("banned=true", &[4]),
        ("banned=false", &[1, 2, 3]),
        ("deleted=true", &[5]),
        ("deleted=false", &[1, 2, 3, 4]),
        ("email=user&role=admin&banned=false", &[1]),
        ("email=user2&role=admin", &[]),
    ] {
        assert_eq!(
            pages(&world, &mut admin, query),
            [users(expected)],
            "{query}"
        );
        let number = u64::try_from(expected.len()).unwrap();
        assert_eq!(count(&world, &mut admin, query), number, "{query}");
    }
}

#[test]
fn api_8_the_cursor_gives_each_user_of_a_filter_one_time() {
    let (world, mut admin, _, _) = team();
    for n in 4..=9 {
        let user = world.user(n);
        if n % 2 == 0 {
            world.ban(user, None);
        }
    }
    let found = pages(&world, &mut admin, "banned=false&limit=2");
    assert_eq!(found, [users(&[1, 2]), users(&[3, 5]), users(&[7, 9])]);
    assert_eq!(count(&world, &mut admin, "banned=false&limit=2"), 6);
}

#[test]
fn adm_1_the_filter_for_the_address_has_no_special_character() {
    let (world, mut admin, _, _) = team();
    for query in [
        "email=%25",
        "email=_",
        "email=user_",
        "email=%5C",
        "email=u*",
    ] {
        assert_eq!(count(&world, &mut admin, query), 0, "{query}");
    }
    let body = json!({"email": "a%b_c@example.com"});
    let user = fixtures::user_id(3);
    assert_eq!(admin.patch(&world, user, &body).code(), DONE);
    for query in ["email=a%25", "email=a%25b_c", "email=a%25b_"] {
        assert_eq!(pages(&world, &mut admin, query), [users(&[3])], "{query}");
    }
    assert_eq!(count(&world, &mut admin, "email=axb"), 0);
}

#[test]
fn adm_1_crd_1_the_filter_for_the_address_converts_an_international_domain() {
    let (world, mut admin, _, user) = team();
    let body = json!({"email": "Ada@bücher.example"});
    assert_eq!(admin.patch(&world, user, &body).code(), DONE);
    for (query, expected) in [
        ("email=ada@b%C3%BCcher.example", &[3][..]),
        ("email=ADA@B%C3%9CCHER.example", &[3]),
        ("email=ada@xn--bcher-kva.example", &[3]),
        // Only ASCII characters, or no `@`: the usual start of the address.
        ("email=ada@xn--b", &[3]),
        ("email=ada@", &[3]),
        ("email=ad", &[3]),
        ("email=b%C3%BCcher", &[]),
        ("email=%C3%BC@example.com", &[]),
        // The domain must be complete.
        ("email=ada@b%C3%BC", &[]),
        ("email=bob@b%C3%BCcher.example", &[]),
    ] {
        let found = pages(&world, &mut admin, query);
        assert_eq!(found, [users(expected)], "{query}");
        let number = u64::try_from(expected.len()).unwrap();
        assert_eq!(count(&world, &mut admin, query), number, "{query}");
    }
    // These domains have no ASCII form that CRD-1 permits.
    for query in ["email=ada@b%C3%BC%20cher", "email=ada@b%C3%BCcher..example"] {
        for path in ["/v1/admin/users", "/v1/admin/users/count"] {
            let answer = admin.get(&world, &format!("{path}?{query}"));
            assert_eq!(answer.field(), ("email", "invalid"), "{path} {query}");
        }
    }
}

#[test]
fn api_8_a_query_that_is_not_valid_gives_the_field() {
    let (world, mut admin, _, _) = team();
    let long = format!("email={}", "a".repeat(255));
    for (query, field) in [
        ("limit=0", ("limit", "out_of_range")),
        ("limit=201", ("limit", "out_of_range")),
        ("limit=x", ("limit", "invalid")),
        ("cursor=x", ("cursor", "invalid")),
        ("banned=1", ("banned", "invalid")),
        ("deleted=yes", ("deleted", "invalid")),
        ("email=", ("email", "invalid")),
        ("role=A%20B", ("role", "invalid")),
        (&long, ("email", "too_long")),
    ] {
        let answer = admin.get(&world, &format!("/v1/admin/users?{query}"));
        assert_eq!(answer.field(), field, "{query}");
    }
}

#[test]
fn adm_1_plt_2_the_list_the_count_and_the_read_of_one_user_emit_no_event() {
    let (world, mut admin, _, user) = team();
    let reads = |admin: &mut Browser| {
        for route in world::routes(user).into_iter().filter(|r| !r.changes) {
            let answer = admin.send(&world, &route.method, &route.path, &route.body);
            assert_eq!(answer.status, 200, "{} {}", route.method, route.path);
        }
        world.events.events().len()
    };
    let before = world.events.events().len();
    assert_eq!(reads(&mut admin), before);
    // The same sink gets the event of a change.
    let body = json!({"name": "New"});
    assert_eq!(admin.patch(&world, user, &body).code(), DONE);
    assert_eq!(world.events.events().len(), before + 1);
    assert_eq!(reads(&mut admin), before + 1);
}

#[test]
fn adm_1_a_user_in_a_response_has_the_fields_of_the_record_and_no_secret() {
    let (world, mut admin, _, user) = team();
    world.give(user, &["support", "sessions"]);
    let reason = json!({"reason": REASON, "expires_at": world.at(60)});
    assert_eq!(admin.ban(&world, user, &reason).code(), DONE);
    let answer = admin.get(&world, &user_path(user));
    let at = serde_json::to_value(world.now()).unwrap();
    let expected = json!({
        "id": user,
        "name": "User 3",
        "email": "user3@example.com",
        "email_verified_at": at,
        "created_at": at,
        "roles": ["sessions", "support"],
        "ban": {
            "reason": REASON,
            "banned_by": admin.user,
            "created_at": at,
            "expires_at": world.at(60),
        },
    });
    assert_eq!(
        answer.body,
        json!({"user": expected.clone(), "second_factor": false})
    );
    let list = admin.get(&world, "/v1/admin/users?email=user3");
    assert_eq!(list.body, json!({"items": [expected]}));
}

#[test]
fn adm_1_the_route_for_one_user_shows_the_second_factor_and_a_deleted_user() {
    let (world, mut admin, _, user) = team();
    let mut browser = world.session(user, Proof::One);
    let start = browser.post(&world, "/v1/two-factor/totp/enroll", &json!({}));
    let secret = start.body["secret"].as_str().unwrap().to_owned();
    assert_eq!(
        admin.get(&world, &user_path(user)).body["second_factor"],
        false
    );
    let body = json!({"code": code(&world, &secret)});
    let done = browser.post(&world, "/v1/two-factor/totp/confirm", &body);
    assert_eq!(done.status, 200, "{done:?}");
    let answer = admin.get(&world, &user_path(user));
    assert_eq!(answer.body["second_factor"], true);
    assert!(!answer.body.to_string().contains(&secret));
    assert_eq!(answer.body["user"].get("deleted_at"), None);

    world.advance(5);
    world.delete(user);
    let answer = admin.get(&world, &user_path(user));
    let at = serde_json::to_value(world.now()).unwrap();
    assert_eq!(answer.body["user"]["deleted_at"], at);
    let unknown = admin.get(&world, &user_path(fixtures::user_id(99)));
    assert_eq!(unknown.code(), NOT_FOUND);
    let malformed = admin.get(&world, "/v1/admin/users/x");
    assert_eq!(malformed.code(), (400, "malformed_request"));
}

fn code(world: &World, secret: &str) -> String {
    use pqauth_two_factor::{base32, totp};
    let seconds = u64::try_from(world.now().unix_micros() / 1_000_000).unwrap();
    let key = base32::decode(secret).unwrap();
    let code = totp::code(&key, totp::step_at(seconds), totp::DIGITS).unwrap();
    code.expose_secret().clone()
}

#[test]
fn adm_1_a_change_of_the_name_writes_and_emits_only_the_names_of_the_fields() {
    let (world, _, mut support, user) = team();
    let answer = support.patch(&world, user, &json!({"name": "Ada"}));
    assert_eq!(answer.code(), DONE);
    assert_eq!(world.stored(user).user.name.as_deref(), Some("Ada"));
    // The same name and an empty change write nothing.
    for body in [json!({"name": "Ada"}), json!({})] {
        assert_eq!(support.patch(&world, user, &body).code(), DONE);
    }
    assert_eq!(
        support.patch(&world, user, &json!({"name": null})).code(),
        DONE
    );
    assert_eq!(world.stored(user).user.name, None);
    let events = world.admin_events();
    assert_eq!(events.len(), 2, "{events:?}");
    for event in events {
        assert_eq!(event.actor, Actor::Administrator(support.user));
        assert_eq!(event.subject, Some(Principal::from(user)));
        let EventKind::UserChanged(change) = event.kind else {
            panic!("{event:?}");
        };
        assert_eq!(change.fields, ["name"]);
    }
}

#[test]
fn adm_1_a_name_that_is_not_valid_changes_nothing() {
    let (world, mut admin, _, user) = team();
    let long = "é".repeat(101);
    for (name, code) in [
        ("", "required"),
        (" \t", "required"),
        ("a\nb", "invalid"),
        (&long, "too_long"),
    ] {
        // One valid field and one field that is not valid: nothing changes.
        let body = json!({"name": name, "email": "new@example.com"});
        assert_eq!(
            admin.patch(&world, user, &body).field(),
            ("name", code),
            "{name}"
        );
    }
    let email = admin.patch(&world, user, &json!({"email": "x"}));
    assert_eq!(email.field().0, "email");
    let null = admin.patch(&world, user, &json!({"email": null}));
    assert_eq!(null.code(), (422, "validation_failed"));
    let found = world.stored(user).user;
    assert_eq!(found.name.as_deref(), Some("User 3"));
    assert_eq!(found.email.unwrap().as_str(), "user3@example.com");
    let name = "é".repeat(100);
    assert_eq!(
        admin.patch(&world, user, &json!({"name": name})).code(),
        DONE
    );
}

#[test]
fn adm_1_user_update_without_user_set_email_cannot_change_the_address() {
    let (world, _, mut support, user) = team();
    for body in [
        json!({"email": "new@example.com"}),
        json!({"email": "new@example.com", "name": "New"}),
        // The answer does not show if the address is the address of the user.
        json!({"email": "user3@example.com"}),
        json!({"email": "x"}),
    ] {
        assert_eq!(support.patch(&world, user, &body).code(), DENIED, "{body}");
        let unknown = support.patch(&world, fixtures::user_id(99), &body);
        assert_eq!(unknown.code(), DENIED, "{body}");
    }
    let found = world.stored(user).user;
    assert_eq!(found.email.unwrap().as_str(), "user3@example.com");
    assert_eq!(found.name.as_deref(), Some("User 3"));
    assert_eq!(world.admin_events().len(), 0);
}

#[test]
fn crd_6_a_change_of_the_address_has_the_effects_of_set_email_and_the_actor_is_the_administrator() {
    let (world, mut admin, _, user) = team();
    let mut session = world.session(user, Proof::One);
    assert!(session.is_signed_in(&world));
    let body = json!({"email": "new@example.com", "name": "New"});
    assert_eq!(admin.patch(&world, user, &body).code(), DONE);
    let found = world.stored(user).user;
    assert_eq!(found.email.unwrap().as_str(), "new@example.com");
    assert_eq!(found.email_verified_at, Some(world.now()));
    assert_eq!(found.name.as_deref(), Some("New"));
    assert!(!session.is_signed_in(&world));
    // The earlier address gets the notice.
    let messages = world.messages();
    let notice = messages
        .iter()
        .any(|message| matches!(message, OutboundEmail::EmailChanged(_)));
    assert!(notice, "{messages:?}");
    let events = world.events.events();
    let about = events
        .iter()
        .filter(|event| event.subject == Some(Principal::from(user)));
    let mut kinds = Vec::new();
    for event in about {
        assert_eq!(event.actor, Actor::Administrator(admin.user), "{event:?}");
        kinds.push(format!("{:?}", event.kind));
    }
    assert!(
        kinds.iter().any(|kind| kind.contains("EmailChanged")),
        "{kinds:?}"
    );
    let changed = r#"UserChanged(UserChange { fields: ["name", "email"] })"#;
    assert!(kinds.iter().any(|kind| kind == changed), "{kinds:?}");
    assert!(!format!("{events:?}").contains("new@example.com"));
}

#[test]
fn adm_1_the_address_of_a_different_user_gives_already_exists_and_changes_nothing() {
    let (world, mut admin, _, user) = team();
    let body = json!({"email": "USER2@example.com", "name": "New"});
    let answer = admin.patch(&world, user, &body);
    assert_eq!(answer.code(), (409, "already_exists"));
    assert_eq!(world.stored(user).user.name.as_deref(), Some("User 3"));
    assert_eq!(world.admin_events().len(), 0);
}

#[test]
fn adm_1_a_role_change_replaces_the_roles_and_the_event_has_the_two_lists() {
    let (world, mut admin, _, user) = team();
    let answer = admin.set_roles(&world, user, &["support", "sessions", "support"]);
    assert_eq!(answer.code(), DONE);
    assert_eq!(world.roles(user), ["sessions", "support"]);
    // The same roles in a different sequence are not a change.
    let again = admin.set_roles(&world, user, &["support", "sessions"]);
    assert_eq!(again.code(), DONE);
    assert_eq!(admin.set_roles(&world, user, &[]).code(), DONE);
    assert_eq!(world.roles(user), [""; 0]);
    let events = world.admin_events();
    let lists: Vec<_> = events
        .iter()
        .map(|event| {
            assert_eq!(event.actor, Actor::Administrator(admin.user));
            assert_eq!(event.subject, Some(Principal::from(user)));
            let EventKind::GlobalRolesChanged(change) = &event.kind else {
                panic!("{event:?}");
            };
            (change.before.clone(), change.after.clone())
        })
        .collect();
    let both = vec![String::from("sessions"), String::from("support")];
    assert_eq!(lists, [(vec![], both.clone()), (both, vec![])]);
}

#[test]
fn adm_1_a_role_that_is_not_in_the_configuration_gives_a_field_error() {
    let (world, mut admin, _, user) = team();
    for role in ["owner", "", "A B"] {
        let answer = admin.set_roles(&world, user, &["support", role]);
        assert_eq!(answer.field(), ("roles", "unknown"), "{role}");
    }
    assert_eq!(world.roles(user), [""; 0]);
}

#[test]
fn adm_1_a_change_of_an_unknown_or_a_deleted_user_gives_not_found() {
    let (world, mut admin, _, user) = team();
    world.delete(user);
    for target in [user, fixtures::user_id(99)] {
        for route in world::routes(target)
            .into_iter()
            .filter(world::on_active_user)
        {
            let answer = admin.send(&world, &route.method, &route.path, &route.body);
            assert_eq!(answer.code(), NOT_FOUND, "{} {}", route.method, route.path);
        }
    }
    for route in world::routes(fixtures::user_id(1)) {
        let path = route.path.replace(&fixtures::user_id(1).to_string(), "x");
        if world::on_active_user(&route) {
            let answer = admin.send(&world, &route.method, &path, &route.body);
            assert_eq!(answer.code(), (400, "malformed_request"), "{path}");
        }
    }
}

/// Each change of the user `target` by `browser`: the name, the roles, the ban and its end.
fn changes(world: &World, browser: &mut Browser, target: UserId) -> Vec<(u16, String)> {
    let mut answers = Vec::new();
    for route in world::routes(target)
        .into_iter()
        .filter(world::on_active_user)
        .take(4)
    {
        let answer = browser.send(world, &route.method, &route.path, &route.body);
        answers.push((answer.status, answer.code().1.to_owned()));
    }
    answers
}

#[test]
fn adm_1_support_cannot_change_ban_or_give_roles_to_an_administrator_with_more_permissions() {
    let (world, admin, mut support, user) = team();
    let denied = (403, String::from("permission_denied"));
    let before = world.stored(admin.user);
    for answer in changes(&world, &mut support, admin.user) {
        assert_eq!(answer, denied);
    }
    assert_eq!(world.stored(admin.user), before);
    // A role with one permission that support does not hold is sufficient.
    world.give(user, &["sessions"]);
    for answer in changes(&world, &mut support, user) {
        assert_eq!(answer, denied);
    }
    // The same roles are permitted.
    world.give(user, &["support"]);
    for (status, code) in changes(&world, &mut support, user) {
        assert_eq!(status, 204, "{code}");
    }
    assert_eq!(world.roles(user), [""; 0]);
}

#[test]
fn adm_1_support_cannot_give_a_role_with_a_permission_that_it_does_not_hold() {
    let (world, _, mut support, user) = team();
    for role in ["admin", "identity", "sessions"] {
        let answer = support.set_roles(&world, user, &["support", role]);
        assert_eq!(answer.code(), DENIED, "{role}");
    }
    assert_eq!(world.roles(user), [""; 0]);
    let answer = support.set_roles(&world, user, &["support"]);
    assert_eq!(answer.code(), DONE);
    assert_eq!(world.roles(user), ["support"]);
}

#[test]
fn adm_1_an_administrator_cannot_change_the_own_roles_but_can_change_the_own_name() {
    let (world, mut admin, _, _) = team();
    let own = admin.user;
    for roles in [&[][..], &["support"], &["admin"], &["admin", "support"]] {
        assert_eq!(admin.set_roles(&world, own, roles).code(), CONFLICT);
    }
    assert_eq!(world.roles(own), ["admin"]);
    assert_eq!(world.admin_events().len(), 0);
    let answer = admin.patch(&world, own, &json!({"name": "Me"}));
    assert_eq!(answer.code(), DONE);
}

/// Runs each change of the user 3 by support. Between the check and the write, the user gets a
/// role with more permissions.
#[test]
fn adm_1_the_batch_examines_the_roles_of_the_user_again() {
    for n in 0..4 {
        let (world, _, mut support, user) = team();
        world.ban(user, None);
        let before = world.stored(user);
        let now = world.now();
        world
            .racing
            .before_write(move |store| give(store, user, &["admin"], now));
        let route = world::routes(user)
            .into_iter()
            .filter(world::on_active_user)
            .nth(n)
            .unwrap();
        let body = if route.method == Method::PUT {
            json!({"roles": ["support"]})
        } else {
            route.body
        };
        let answer = support.send(&world, &route.method, &route.path, &body);
        assert_eq!(answer.code(), DENIED, "{} {}", route.method, route.path);
        let after = world.stored(user);
        assert_eq!(after.roles, ["admin"]);
        assert_eq!((after.user, after.ban), (before.user, before.ban));
        assert_eq!(world.admin_events().len(), 0);
    }
}

#[test]
fn adm_1_the_batch_examines_the_roles_and_the_ban_of_the_administrator_again() {
    for banned in [false, true] {
        for n in 0..4 {
            let (world, _, mut support, user) = team();
            world.ban(user, None);
            let before = world.stored(user);
            let (now, caller) = (world.now(), support.user);
            world.racing.before_write(move |store| {
                if banned {
                    world::ban(store, caller, now, None);
                } else {
                    give(store, caller, &["sessions"], now);
                }
            });
            let route = world::routes(user)
                .into_iter()
                .filter(world::on_active_user)
                .nth(n)
                .unwrap();
            let body = if route.method == Method::PUT {
                json!({"roles": ["support"]})
            } else {
                route.body
            };
            let answer = support.send(&world, &route.method, &route.path, &body);
            let expected = if banned { world::DISABLED } else { DENIED };
            assert_eq!(answer.code(), expected, "{} {}", route.method, route.path);
            assert!(!answer.body.to_string().contains(REASON));
            assert_eq!(world.stored(user), before);
        }
    }
}

#[test]
fn adm_1_the_loss_of_user_set_email_before_the_write_stops_the_change_of_the_address() {
    let (world, mut admin, _, user) = team();
    let (now, caller) = (world.now(), admin.user);
    world
        .racing
        .before_write(move |store| give(store, caller, &["support"], now));
    let answer = admin.patch(&world, user, &json!({"email": "new@example.com"}));
    assert_eq!(answer.code(), DENIED);
    let found = world.stored(user).user;
    assert_eq!(found.email.unwrap().as_str(), "user3@example.com");
}

#[test]
fn adm_1_the_same_address_is_a_change_if_it_is_not_verified() {
    let (world, mut admin, _, _) = team();
    let user = fixtures::user_id(7);
    world.ports.store.insert_user(User {
        id: user,
        email: Some(Email::new("seven@example.com")),
        email_verified_at: None,
        name: None,
    });
    let body = json!({"email": "seven@example.com"});
    for _ in 0..2 {
        assert_eq!(admin.patch(&world, user, &body).code(), DONE);
        let verified = world.stored(user).user.email_verified_at;
        assert_eq!(verified, Some(world.now()));
    }
    assert_eq!(world.admin_events().len(), 1);
}

#[test]
fn adm_1_a_permitted_change_of_the_roles_at_the_same_time_does_not_stop_the_write() {
    let (world, mut admin, _, user) = team();
    let now = world.now();
    let mut first = true;
    world.racing.before_write(move |store| {
        if core::mem::take(&mut first) {
            give(store, user, &["support"], now);
        }
    });
    let answer = admin.set_roles(&world, user, &["sessions"]);
    assert_eq!(answer.code(), DONE);
    assert_eq!(world.roles(user), ["sessions"]);
    let EventKind::GlobalRolesChanged(change) = &world.admin_events()[0].kind else {
        panic!("no role change");
    };
    // The event has the roles that the batch replaced, not the roles of the first read.
    assert_eq!(change.before, ["support"]);
}

/// Writes `name` and the verified address `email` of `user`, as a different request does.
fn rewrite(store: &MemoryStore, user: UserId, name: &str, email: &str, at: Timestamp) {
    let target = Target {
        user,
        roles: &[],
        authority: None,
        seen: None,
    };
    let email = Email::new(email);
    let update = UserUpdate {
        name: Some(Some(name)),
        email: Some(&email),
    };
    let written = now_or_never(store.update_user(target, update, at)).unwrap();
    assert!(matches!(written, Ok(Written::Done(_))), "{written:?}");
}

/// The first value of the request is equal to the stored value. Before the write, a different
/// request changes the two values. The result must be the result of one of the two requests.
#[test]
fn adm_1_a_change_compares_the_request_with_the_values_of_a_different_request_again() {
    let same_name = json!({"name": "User 3", "email": "b@example.com"});
    let same_email = json!({"name": "New", "email": "user3@example.com"});
    for body in [same_name, same_email] {
        let (world, mut admin, _, user) = team();
        let now = world.now();
        let mut open = true;
        world.racing.before_write(move |store| {
            if core::mem::take(&mut open) {
                rewrite(store, user, "Carol", "c@example.com", now);
            }
        });
        assert_eq!(admin.patch(&world, user, &body).code(), DONE);
        let found = world.stored(user).user;
        let after = json!({"name": found.name, "email": found.email.unwrap().as_str()});
        assert_eq!(after, body);
        let events = world.admin_events();
        assert_eq!(events.len(), 1);
        let EventKind::UserChanged(change) = &events[0].kind else {
            panic!("{events:?}");
        };
        assert_eq!(change.fields, ["name", "email"]);
    }
}

#[test]
fn adm_1_a_change_that_a_different_request_already_did_writes_nothing() {
    let (world, mut admin, _, user) = team();
    let (before, body) = (
        world.now(),
        json!({"name": "Bob", "email": "b@example.com"}),
    );
    world.advance(5);
    world
        .racing
        .before_write(move |store| rewrite(store, user, "Bob", "b@example.com", before));
    assert_eq!(admin.patch(&world, user, &body).code(), DONE);
    let found = world.stored(user).user;
    assert_eq!(found.name.as_deref(), Some("Bob"));
    assert_eq!(found.email_verified_at, Some(before));
    assert_eq!(world.admin_events().len(), 0);
}

#[test]
fn adm_1_a_change_gives_conflict_if_the_roles_change_at_each_attempt() {
    let (world, mut admin, _, user) = team();
    let now = world.now();
    let mut n = 0;
    world.racing.before_write(move |store| {
        n += 1;
        let role = if n % 2 == 0 { "support" } else { "sessions" };
        give(store, user, &[role], now);
    });
    let answer = admin.patch(&world, user, &json!({"email": "new@example.com"}));
    assert_eq!(answer.code(), CONFLICT);
    let found = world.stored(user).user;
    assert_eq!(found.email.unwrap().as_str(), "user3@example.com");
}
