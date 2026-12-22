//! The list, the new name and the deletion of the passkeys through the HTTP kernel with the
//! memory store (PKY-9).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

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
