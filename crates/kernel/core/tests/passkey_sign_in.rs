//! The kernel part of a passkey sign-in (PKY-10): the user verification, the assurance, the
//! second-factor gate and the device confirmation.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod world;

use pqauth_core::contracts::Authenticated;
use pqauth_core::contracts::FactorKind;
use pqauth_core::session::{AuthMethod, Strength};
use pqauth_core::sign_in::SignInOutcome;
use pqauth_core::{Caller, ErrorCode};
use pqauth_types::UserId;
use world::World;

fn passkey(user: UserId, user_verified: bool) -> Authenticated {
    Authenticated::new(user)
        .method(AuthMethod::Passkey, Strength::PostQuantum)
        .user_verified(user_verified)
}

#[test]
fn pky_10_a_user_verified_passkey_gives_assurance_2_and_no_second_factor() {
    let world = World::with(|builder| builder.feature(world::TwoFactor));
    let user = world.user(1);
    let outcome = world.complete(&world.cx(Caller::default()), passkey(user, true));
    let Ok(SignInOutcome::Complete(issued)) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(issued.methods, [AuthMethod::Passkey]);
    assert_eq!(issued.assurance, 2);
    let cx = world.cx_with_token(issued.token.expose_secret());
    let session = &cx.session().unwrap().session;
    assert_eq!((session.assurance, session.fresh_assurance), (2, 2));
}

#[test]
fn pky_10_a_passkey_without_user_verification_asks_for_the_second_factor() {
    let world = World::with(|builder| builder.feature(world::TwoFactor));
    let user = world.user(1);
    let outcome = world.complete(&world.cx(Caller::default()), passkey(user, false));
    let Ok(SignInOutcome::ChallengeRequired { methods, .. }) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(methods, [FactorKind::Totp]);
}

#[test]
fn pky_10_a_passkey_without_user_verification_gives_assurance_1() {
    let world = World::new();
    let user = world.user(1);
    let outcome = world.complete(&world.cx(Caller::default()), passkey(user, false));
    let Ok(SignInOutcome::Complete(issued)) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(issued.assurance, 1);
}

#[test]
fn pky_10_only_a_post_quantum_passkey_gets_assurance_2_from_the_user_verification() {
    let world = World::new();
    let user = world.user(1);
    for attempt in [
        Authenticated::new(user).user_verified(true),
        Authenticated::new(user)
            .method(AuthMethod::Passkey, Strength::Classical)
            .user_verified(true),
    ] {
        let outcome = world.complete(&world.cx(Caller::default()), attempt);
        let assurance = match outcome {
            Ok(SignInOutcome::Complete(issued)) => issued.assurance,
            // SES-11: a password sign-in on an unknown browser waits for the confirmation.
            Ok(SignInOutcome::ChallengeRequired { .. }) => 1,
            other => panic!("{other:?}"),
        };
        assert_eq!(assurance, 1);
    }
}

#[test]
fn pky_10_ses_11_a_passkey_sign_in_needs_no_confirmation_and_the_browser_becomes_known() {
    let world = World::new();
    let user = world.user(1);
    let outcome = world.complete(&world.cx(Caller::default()), passkey(user, false));
    let Ok(SignInOutcome::Complete(issued)) = outcome else {
        panic!("{outcome:?}");
    };
    assert!(issued.device.is_some());
    assert!(!issued.device_extended);
}

#[test]
fn pky_10_a_gate_that_refuses_also_refuses_a_user_verified_passkey() {
    let world = World::with(|builder| builder.feature(world::Banned));
    let user = world.user(1);
    let error = world
        .complete(&world.cx(Caller::default()), passkey(user, true))
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::PermissionDenied);
}
