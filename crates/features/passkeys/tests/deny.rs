//! The deletion of the passkeys that a user added during a denied sign-in (PKY-11).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use pqauth_core::events::{EventKind, PasskeyChange, Principal};
use pqauth_core::mail::{OutboundEmail, PasskeyAction};
use pqauth_core::{Caller, Cx};
use pqauth_testkit::now_or_never;
use pqauth_types::{PasskeyId, Timestamp, UserId};
use world::{Authenticator, World};

/// Calls each deletion of the new passkeys of the kernel, as a deny does.
fn revoke(world: &World, user: UserId, since: Timestamp) {
    let cx = now_or_never(Cx::resolve(&world.auth, Caller::default()))
        .unwrap()
        .unwrap();
    let revocations = world.auth.contracts().passkey_revocations();
    assert_eq!(revocations.len(), 1);
    for revocation in revocations {
        now_or_never(revocation.delete_added_since(&cx, user, since))
            .unwrap()
            .unwrap();
    }
}

/// Gives the passkeys of each deletion event. The user 1 is the subject of each event.
fn deleted(world: &World) -> Vec<PasskeyId> {
    let user = Principal::from(pqauth_testkit::fixtures::user_id(1));
    let events = world.passkey_events().into_iter();
    events
        .filter_map(|event| match event.kind {
            EventKind::PasskeyDeleted(PasskeyChange { passkey_id, .. }) => {
                assert_eq!(event.subject, Some(user.clone()));
                Some(passkey_id)
            }
            _ => None,
        })
        .collect()
}

/// Gives the name of each deletion notice.
fn deletion_notices(world: &World) -> Vec<String> {
    let messages = world.messages().into_iter();
    messages
        .filter_map(|message| match message {
            OutboundEmail::PasskeyChanged(notice) if notice.change == PasskeyAction::Deleted => {
                Some(notice.passkey_name)
            }
            _ => None,
        })
        .collect()
}

#[test]
fn pky_11_the_deletion_removes_only_the_passkeys_added_since_the_start() {
    let world = World::new();
    let ada = world.client(1);
    ada.register(&world, &Authenticator::new(1));
    world.advance(60);
    let since = world.now();
    let new = ada.register(&world, &Authenticator::new(2));
    let new: PasskeyId = new["id"].as_str().unwrap().parse().unwrap();
    revoke(&world, ada.user, since);
    let kept: Vec<_> = world
        .stored(ada.user)
        .iter()
        .map(|p| p.credential_id.clone())
        .collect();
    assert_eq!(kept, [vec![1; 16]]);
    assert_eq!(deleted(&world), [new]);
    assert_eq!(deletion_notices(&world), ["Passkey"]);
    // Each step is safe to repeat.
    revoke(&world, ada.user, since);
    assert_eq!(deleted(&world), [new]);
    assert_eq!(world.stored(ada.user).len(), 1);
}

#[test]
fn pky_11_the_deletion_removes_also_the_last_sign_in_method() {
    let world = World::passkeys_only();
    let ada = world.client(1);
    let since = world.now();
    ada.register(&world, &Authenticator::new(1));
    revoke(&world, ada.user, since);
    assert_eq!(world.stored(ada.user).len(), 0);
    assert_eq!(deleted(&world).len(), 1);
}
