//! The list, the new name and the deletion of the passkeys through the HTTP kernel with the
//! memory store (PKY-9).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use pqauth_core::events::{EventKind, PasskeyChange};
use pqauth_passkeys::store::PasskeyStore as _;
use pqauth_testkit::now_or_never;
use pqauth_types::PasskeyId;
use serde_json::json;
use world::{Authenticator, DAY, World};

const NOT_FOUND: (u16, &str) = (404, "not_found");

#[test]
fn pky_9_the_list_gives_the_record_of_each_passkey_and_never_the_key() {
    let world = World::new();
    let ada = world.client(1);
    let bob = world.client(2);
    let first = ada.register(&world, &Authenticator::new(1));
    world.advance(10);
    let second = ada.register(&world, &Authenticator::new(2));
    bob.register(&world, &Authenticator::new(3));
    let list = ada.list(&world);
    assert_eq!(list.status, 200);
    assert_eq!(list.body, json!({"passkeys": [first, second]}));
    let item = list.body["passkeys"][0].as_object().unwrap();
    let mut keys: Vec<&str> = item.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "algorithm",
            "backed_up",
            "backup_eligible",
            "created_at",
            "id",
            "last_used_at",
            "name",
            "strength"
        ]
    );
}

#[test]
fn pky_9_the_list_must_have_a_session_but_not_a_fresh_session() {
    let world = World::new();
    let ada = world.client(1);
    ada.register(&world, &Authenticator::new(1));
    world.advance(DAY);
    assert_eq!(
        ada.list(&world).body["passkeys"].as_array().unwrap().len(),
        1
    );
}

#[test]
fn pky_9_a_new_name_changes_only_a_passkey_of_the_user() {
    let world = World::new();
    let ada = world.client(1);
    let bob = world.client(2);
    let passkey = ada.register(&world, &Authenticator::new(1));
    let id = passkey["id"].as_str().unwrap();
    world.advance(DAY);
    let answer = ada.rename(&world, id, "Laptop");
    assert_eq!(answer.status, 200, "{:?}", answer.body);
    assert_eq!(answer.body["name"], "Laptop");
    assert_eq!(world.stored(ada.user)[0].name, "Laptop");
    assert_eq!(bob.rename(&world, id, "Mine").code(), NOT_FOUND);
    assert_eq!(world.stored(ada.user)[0].name, "Laptop");
    // A passkey that the user does not have comes before a problem of the name.
    assert_eq!(bob.rename(&world, id, "").code(), NOT_FOUND);
    assert_eq!(
        ada.rename(&world, id, "").code(),
        (422, "validation_failed")
    );
    assert_eq!(
        ada.rename(&world, "x", "Laptop").code(),
        (400, "malformed_request")
    );
}

#[test]
fn pky_9_a_deletion_must_have_a_fresh_session_and_a_passkey_of_the_user() {
    let world = World::new();
    let ada = world.client(1);
    let bob = world.client(2);
    let passkey = ada.register(&world, &Authenticator::new(1));
    let id = passkey["id"].as_str().unwrap();
    assert_eq!(bob.delete(&world, id).code(), NOT_FOUND);
    assert_eq!(ada.delete(&world, "x").code(), (400, "malformed_request"));
    world.advance(DAY);
    let answer = ada.delete(&world, id);
    assert_eq!(answer.code(), (403, "reauthentication_required"));
    let fresh = world.session(ada.user, 9);
    let answer = fresh.delete(&world, id);
    assert_eq!(answer.status, 204, "{:?}", answer.body);
    assert_eq!(world.stored(ada.user), []);
    assert_eq!(fresh.delete(&world, id).code(), NOT_FOUND);
}

/// Registers a passkey of `ada`, and gives its identifier.
fn registered(world: &World, ada: &world::Client) -> PasskeyId {
    let body = ada.register(world, &Authenticator::new(1));
    body["id"].as_str().unwrap().parse().unwrap()
}

#[test]
fn pky_9_a_second_new_name_after_the_write_does_not_change_the_answer() {
    let world = World::new();
    let ada = world.client(1);
    let id = registered(&world, &ada);
    let store = world.ports.store.clone();
    let user = ada.user;
    world.hooks.after_rename(move || {
        let renamed = now_or_never(store.rename_passkey(user, id, "Other")).unwrap();
        assert_eq!(renamed, Ok(true));
    });
    let answer = ada.rename(&world, &id.to_string(), "Laptop");
    assert_eq!(answer.status, 200, "{:?}", answer.body);
    assert_eq!(answer.body["name"], "Laptop");
    assert_eq!(answer.body["id"], id.to_string());
    assert_eq!(world.stored(ada.user)[0].name, "Other");
}

#[test]
fn pky_9_a_deletion_after_the_write_keeps_the_answer_and_the_event() {
    let world = World::new();
    let ada = world.client(1);
    let id = registered(&world, &ada);
    let store = world.ports.store.clone();
    let user = ada.user;
    world.hooks.after_rename(move || {
        let deleted = now_or_never(store.delete_passkey(user, id)).unwrap();
        assert_eq!(deleted, Ok(true));
    });
    let answer = ada.rename(&world, &id.to_string(), "Laptop");
    assert_eq!(answer.status, 200, "{:?}", answer.body);
    assert_eq!(answer.body["name"], "Laptop");
    let change = PasskeyChange {
        passkey_id: id,
        algorithm: -49,
    };
    let kinds: Vec<EventKind> = world.passkey_events().into_iter().map(|e| e.kind).collect();
    assert_eq!(
        kinds,
        [
            EventKind::PasskeyCreated(change),
            EventKind::PasskeyChanged(change)
        ]
    );
}
