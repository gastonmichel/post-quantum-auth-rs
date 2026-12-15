//! The addresses that the request of a sign-in link accepts (CRD-1, PWL-1).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;

use pqauth_core::user::User;
use pqauth_testkit::fixtures;
use pqauth_types::{Email, UserId};
use world::{Browser, World, json, problem};

/// One address with an international domain, and the form that pqauth stores.
const UNICODE: &str = "ada@b\u{fc}cher.example";
const ASCII: &str = "ada@xn--bcher-kva.example";

/// Writes a user with the address `address`, and gives its identifier.
fn insert(world: &World, address: &str) -> UserId {
    let id = fixtures::user_id(1);
    world.ports.store.insert_user(User {
        id,
        email: Some(Email::new(address)),
        email_verified_at: Some(world.now()),
        name: None,
    });
    id
}

#[test]
fn crd_1_the_two_forms_of_an_international_domain_sign_in_the_same_user() {
    for address in [UNICODE, ASCII, "ADA@B\u{dc}CHER.example"] {
        let world = World::new();
        let user = insert(&world, ASCII);
        let mut browser = Browser::default();
        assert_eq!(browser.ask(&world, address).status(), 202);
        let to = world.last_link().to;
        assert_eq!(to.as_str().to_lowercase(), ASCII, "{address}");
        let response = browser.open_link(&world, &world.link_token());
        assert_eq!(json(&response)["user"]["id"], user.to_string(), "{address}");
    }
}

#[test]
fn crd_1_a_sign_in_link_that_creates_a_user_stores_the_ascii_form() {
    let world = World::with(
        |mut config| {
            config.allow_sign_up = true;
            config
        },
        |builder| builder,
    );
    let mut browser = Browser::default();
    browser.ask(&world, UNICODE);
    assert_eq!(world.last_link().to, Email::new(ASCII));
    let response = browser.open_link(&world, &world.link_token());
    assert_eq!(json(&response)["user"]["email"], ASCII);
}

#[test]
fn crd_1_an_address_that_is_not_permitted_gets_the_same_response_if_it_is_registered_or_not() {
    for address in [
        "eve,ada@example.com",
        "\"ada\"@example.com",
        "b\u{fc}cher@example.com",
        "ada @example.com",
        "ada@example.com.",
        "ada@ex%61mple.com",
        "ada@1.2.3.4",
        "ada@[127.0.0.1]",
    ] {
        let free = World::new();
        let unknown = Browser::default().ask(&free, address);
        assert_eq!(
            problem(&unknown),
            (422, String::from("validation_failed")),
            "{address}"
        );
        assert_eq!(
            json(&unknown)["errors"],
            serde_json::json!([{"field": "email", "code": "invalid"}])
        );
        // A row with this address exists only if the application wrote it.
        let taken = World::new();
        insert(&taken, address);
        let registered = Browser::default().ask(&taken, address);
        assert_eq!(registered.status(), unknown.status());
        assert_eq!(registered.headers(), unknown.headers());
        assert_eq!(registered.body().bytes(), unknown.body().bytes());
        assert_eq!(taken.messages(), []);
        assert_eq!(free.messages(), []);
    }
}

#[test]
fn crd_1_the_recipient_limit_counts_the_two_forms_of_a_domain_together() {
    let world = World::new();
    insert(&world, ASCII);
    for address in [UNICODE, ASCII, UNICODE, ASCII] {
        world.ports.clock.advance(Duration::from_mins(2));
        assert_eq!(Browser::default().ask(&world, address).status(), 202);
    }
    // ARC-7: 3 messages in each hour.
    assert_eq!(world.messages().len(), 3);
}
