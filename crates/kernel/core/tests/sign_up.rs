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
use pqauth_core::users::{
    NewUser, SignUpMode, SignUpSource, create_user, create_user_with, create_user_with_id,
};
use pqauth_core::{AuthError, Caller, ErrorCode, FieldError};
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

#[test]
fn arc_13_create_user_with_writes_the_user_through_the_batch_of_the_feature() {
    let log = Arc::new(EventLog::default());
    let world = World::with(|builder| builder.feature(Listening(log.clone())));
    let written = std::sync::Mutex::new(None);
    let store = world.auth.store();
    let user = now_or_never(create_user_with(
        &world.cx(Caller::default()),
        ada(),
        SignUpSource::SignUp,
        |user, at| {
            *written.lock().unwrap() = Some((user.clone(), at));
            async move { store.create_user(&user, at).await }
        },
    ))
    .unwrap()
    .unwrap();
    assert_eq!(*written.lock().unwrap(), Some((user.clone(), world.now())));
    assert_eq!(log.events(), [KernelEvent::UserCreated(user.id)]);
}

#[test]
fn arc_13_create_user_with_obeys_the_mode_and_does_not_call_the_writer() {
    let world = in_mode(SignUpMode::Closed);
    let error = now_or_never(create_user_with(
        &world.cx(Caller::default()),
        ada(),
        SignUpSource::SignUp,
        |_, _| async { panic!("the writer must not run") },
    ))
    .unwrap()
    .unwrap_err();
    assert_eq!(error.code(), ErrorCode::SignUpNotPermitted);
}

#[test]
fn arc_13_create_user_with_gives_already_exists_for_a_constraint_of_the_batch() {
    let world = World::new();
    let error = now_or_never(create_user_with(
        &world.cx(Caller::default()),
        ada(),
        SignUpSource::SignUp,
        |_, _| async { Err(pqauth_core::store::StoreError::Constraint) },
    ))
    .unwrap()
    .unwrap_err();
    assert_eq!(error.code(), ErrorCode::AlreadyExists);
}

fn with_address(address: &str) -> NewUser {
    NewUser {
        email: Some(Email::new(address)),
        ..ada()
    }
}

#[test]
fn crd_1_create_user_refuses_an_address_that_is_not_permitted() {
    let log = Arc::new(EventLog::default());
    let world = World::with(|builder| builder.feature(Listening(log.clone())));
    for address in ["eve,ada@example.com", "ada@127.0.0.1", "ada@example.com."] {
        let error = now_or_never(create_user(
            &world.cx(Caller::default()),
            with_address(address),
            SignUpSource::ServerApi,
        ))
        .unwrap()
        .unwrap_err();
        assert_eq!(error.code(), ErrorCode::ValidationFailed, "{address}");
        assert_eq!(error.fields(), [FieldError::new("email", "invalid")]);
    }
    assert_eq!(log.events(), []);
}

#[test]
fn crd_1_create_user_stores_the_ascii_form_of_an_international_domain() {
    let world = World::new();
    let user = now_or_never(create_user(
        &world.cx(Caller::default()),
        with_address("Ada@b\u{fc}cher.example"),
        SignUpSource::ServerApi,
    ))
    .unwrap()
    .unwrap();
    assert_eq!(user.email, Some(Email::new("Ada@xn--bcher-kva.example")));
    let stored = now_or_never(world.auth.store().find_user(user.id)).unwrap();
    assert_eq!(stored, Ok(Some(user)));
}

#[test]
fn crd_1_create_user_with_refuses_the_address_and_does_not_call_the_writer() {
    let world = World::new();
    let error = now_or_never(create_user_with(
        &world.cx(Caller::default()),
        with_address("eve,ada@example.com"),
        SignUpSource::ServerApi,
        |_, _| async { panic!("the writer must not run") },
    ))
    .unwrap()
    .unwrap_err();
    assert_eq!(error.code(), ErrorCode::ValidationFailed);
}

#[test]
fn crd_1_create_user_with_gives_the_ascii_form_to_the_writer() {
    let world = World::new();
    let written = std::sync::Mutex::new(None);
    now_or_never(create_user_with(
        &world.cx(Caller::default()),
        with_address("ada@b\u{fc}cher.example"),
        SignUpSource::ServerApi,
        |user, _| {
            *written.lock().unwrap() = user.email;
            async { Ok(()) }
        },
    ))
    .unwrap()
    .unwrap();
    assert_eq!(
        *written.lock().unwrap(),
        Some(Email::new("ada@xn--bcher-kva.example"))
    );
}

#[test]
fn crd_1_create_user_accepts_a_user_with_no_address() {
    let world = World::new();
    let new = NewUser {
        email: None,
        email_verified: false,
        name: None,
    };
    let cx = world.cx(Caller::default());
    let user = now_or_never(create_user(&cx, new, SignUpSource::ServerApi))
        .unwrap()
        .unwrap();
    assert_eq!(user.email, None);
}

#[test]
fn pky_13_create_user_with_id_gives_the_identifier_to_the_writer() {
    let log = Arc::new(EventLog::default());
    let world = World::with(|builder| builder.feature(Listening(log.clone())));
    let id = pqauth_types::UserId::new(world.now(), [7; 10]).unwrap();
    let store = world.auth.store();
    let user = now_or_never(create_user_with_id(
        &world.cx(Caller::default()),
        id,
        ada(),
        SignUpSource::SignUp,
        |user, at| async move { store.create_user(&user, at).await },
    ))
    .unwrap()
    .unwrap();
    assert_eq!(user.id, id);
    assert_eq!(user.email_verified_at, Some(world.now()));
    let stored = now_or_never(world.auth.store().find_user(id)).unwrap();
    assert_eq!(stored, Ok(Some(user)));
    assert_eq!(log.events(), [KernelEvent::UserCreated(id)]);
}

#[test]
fn pky_13_create_user_with_id_obeys_the_mode_and_does_not_call_the_writer() {
    let world = in_mode(SignUpMode::InvitationOnly);
    let id = pqauth_types::UserId::new(world.now(), [7; 10]).unwrap();
    let error = now_or_never(create_user_with_id(
        &world.cx(Caller::default()),
        id,
        ada(),
        SignUpSource::SignUp,
        |_, _| async { panic!("the writer must not run") },
    ))
    .unwrap()
    .unwrap_err();
    assert_eq!(error.code(), ErrorCode::SignUpNotPermitted);
}
