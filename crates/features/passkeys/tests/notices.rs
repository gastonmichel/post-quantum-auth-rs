//! The events and the notice of the passkeys (PKY-9, PLT-2, ADP-20).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use pqauth_core::events::{EventKind, Outcome, PasskeyChange, Principal};
use pqauth_core::mail::{OutboundEmail, PasskeyAction};
use pqauth_types::PasskeyId;
use world::{Authenticator, World};

/// Gives the change and the name of each notice of a passkey.
fn notices(world: &World) -> Vec<(PasskeyAction, String, String)> {
    let messages = world.messages().into_iter();
    messages
        .filter_map(|message| match message {
            OutboundEmail::PasskeyChanged(notice) => Some((
                notice.change,
                notice.passkey_name,
                notice.to.as_str().to_owned(),
            )),
            _ => None,
        })
        .collect()
}

#[test]
fn pky_9_the_events_have_the_user_the_passkey_and_the_algorithm_and_no_name() {
    let world = World::new();
    let ada = world.client(1);
    let body = ada.register(&world, &Authenticator::new(1));
    let id: PasskeyId = body["id"].as_str().unwrap().parse().unwrap();
    ada.rename(&world, &id.to_string(), "Laptop");
    ada.delete(&world, &id.to_string());
    let change = PasskeyChange {
        passkey_id: id,
        algorithm: -49,
    };
    let events = world.passkey_events();
    let kinds: Vec<EventKind> = events.iter().map(|e| e.kind.clone()).collect();
    assert_eq!(
        kinds,
        [
            EventKind::PasskeyCreated(change),
            EventKind::PasskeyChanged(change),
            EventKind::PasskeyDeleted(change),
        ]
    );
    for event in &events {
        assert_eq!(event.outcome, Outcome::Success);
        assert_eq!(event.subject, Some(Principal::from(ada.user)));
        let text = serde_json::to_string(event).unwrap();
        assert!(
            !text.contains("Laptop") && !text.contains("\"Passkey\""),
            "{text}"
        );
    }
    let text = serde_json::to_value(&events[0].kind).unwrap();
    assert_eq!(
        text,
        serde_json::json!({"passkey_created": {"passkey_id": id, "algorithm": -49}})
    );
}

#[test]
fn pky_9_an_added_and_a_deleted_passkey_send_the_notice_and_a_new_name_does_not() {
    let world = World::new();
    let ada = world.client(1);
    let body = ada.register(&world, &Authenticator::new(1));
    let id = body["id"].as_str().unwrap();
    ada.rename(&world, id, "Laptop");
    ada.delete(&world, id);
    let to = "user1@example.com".to_owned();
    assert_eq!(
        notices(&world),
        [
            (PasskeyAction::Added, "Passkey".to_owned(), to.clone()),
            (PasskeyAction::Deleted, "Laptop".to_owned(), to),
        ]
    );
}

#[test]
fn pky_9_a_failed_notice_does_not_stop_the_change() {
    let world = World::with_failing_mailer();
    let ada = world.client(1);
    let body = ada.register(&world, &Authenticator::new(1));
    world.ports.spawner.run_until_idle();
    assert_eq!(world.stored(ada.user).len(), 1);
    let answer = ada.delete(&world, body["id"].as_str().unwrap());
    world.ports.spawner.run_until_idle();
    assert_eq!(answer.status, 204);
    assert_eq!(world.stored(ada.user), []);
}
