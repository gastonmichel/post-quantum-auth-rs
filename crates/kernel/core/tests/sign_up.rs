//! The scenarios of the sign-up mode and of the one function that creates a user (ARC-13).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::sync::Arc;

use pqauth_core::contracts::KernelEvent;
use pqauth_core::user::User;
use pqauth_core::users::{NewUser, SignUpMode, SignUpSource, create_user};
use pqauth_core::{AuthError, Caller, ErrorCode};
use pqauth_testkit::now_or_never;
use pqauth_types::Email;
use world::{EventLog, Listening, World};

fn ada() -> NewUser {
    NewUser {
        email: Some(Email::new("ada@example.com")),
        email_verified: true,
        name: Some(String::from("Ada")),
    }
}

fn create(world: &World, source: SignUpSource) -> Result<User, AuthError> {
    now_or_never(create_user(&world.cx(Caller::default()), ada(), source)).unwrap()
}

fn in_mode(mode: SignUpMode) -> World {
    World::with(|builder| builder.sign_up_mode(mode))
}

#[test]
fn arc_13_the_default_mode_is_open_and_each_sign_up_method_can_create_an_account() {
    let world = World::new();
    assert_eq!(world.auth.sign_up_mode(), SignUpMode::Open);
    let user = create(&world, SignUpSource::SignUp).unwrap();
    assert_eq!(user.email, Some(Email::new("ada@example.com")));
    assert_eq!(user.email_verified_at, Some(world.now()));
    assert_eq!(user.name.as_deref(), Some("Ada"));
    let stored = now_or_never(world.auth.store().find_user(user.id)).unwrap();
    assert_eq!(stored, Ok(Some(user)));
}

#[test]
fn arc_13_the_invitation_only_mode_creates_an_account_only_with_an_invitation() {
    let world = in_mode(SignUpMode::InvitationOnly);
    let error = create(&world, SignUpSource::SignUp).unwrap_err();
    assert_eq!(error.code(), ErrorCode::SignUpNotPermitted);
    assert!(create(&world, SignUpSource::Invitation).is_ok());
}

#[test]
fn arc_13_the_closed_mode_creates_an_account_only_through_the_server_side_api() {
    let world = in_mode(SignUpMode::Closed);
    for source in [SignUpSource::SignUp, SignUpSource::Invitation] {
        let error = create(&world, source).unwrap_err();
        assert_eq!(error.code(), ErrorCode::SignUpNotPermitted);
    }
    assert!(create(&world, SignUpSource::ServerApi).is_ok());
}

#[test]
fn arc_13_a_refused_sign_up_writes_no_user_and_emits_no_event() {
    let log = Arc::new(EventLog::default());
    let world = World::with(|builder| {
        builder
            .sign_up_mode(SignUpMode::Closed)
            .feature(Listening(log.clone()))
    });
    create(&world, SignUpSource::SignUp).unwrap_err();
    assert_eq!(log.events(), []);
    assert!(create(&world, SignUpSource::ServerApi).is_ok());
}

#[test]
fn arc_13_a_new_user_emits_user_created_to_the_listeners() {
    let log = Arc::new(EventLog::default());
    let world = World::with(|builder| builder.feature(Listening(log.clone())));
    let user = create(&world, SignUpSource::SignUp).unwrap();
    assert_eq!(log.events(), [KernelEvent::UserCreated(user.id)]);
}

#[test]
fn arc_13_a_second_account_with_the_same_address_gives_already_exists() {
    let world = World::new();
    create(&world, SignUpSource::SignUp).unwrap();
    let error = create(&world, SignUpSource::SignUp).unwrap_err();
    assert_eq!(error.code(), ErrorCode::AlreadyExists);
}
