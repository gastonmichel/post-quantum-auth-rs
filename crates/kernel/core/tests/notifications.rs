//! The scenarios of the notifications (ARC-11).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use pqauth_core::Caller;
use pqauth_core::challenge::ChallengePurpose;
use pqauth_core::contracts::Authenticated;
use pqauth_core::mail::OutboundEmail;
use pqauth_core::sign_in::SignInOutcome;
use world::World;

#[test]
fn arc_11_the_kernel_sends_a_message_through_the_spawner_after_the_commit() {
    let world = World::new();
    let user = world.user(1);
    let outcome = world
        .complete(&world.cx(Caller::default()), Authenticated::new(user))
        .unwrap();
    assert!(matches!(outcome, SignInOutcome::ChallengeRequired { .. }));
    let challenges = world.ports.store.challenges();
    assert_eq!(challenges.len(), 1);
    assert_eq!(challenges[0].purpose, ChallengePurpose::DeviceConfirmation);
    assert_eq!(world.ports.outbox.messages(), []);
    assert_eq!(world.ports.spawner.pending(), 1);
    assert_eq!(world.ports.spawner.run_until_idle(), 1);
    let messages = world.ports.outbox.messages();
    assert!(matches!(
        messages.as_slice(),
        [OutboundEmail::DeviceConfirmation(_)]
    ));
}
