//! The scenarios of the lifecycle hooks (ARC-8, ARC-12, ARC-13).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::sync::{Arc, Mutex};

use pqauth_core::contracts::Authenticated;
use pqauth_core::events::{EventKind, Outcome};
use pqauth_core::hooks::{
    HookDecision, HookError, HookName, Hooks, Refusal, SessionCreating, SignInCompleting,
    UserCreating, UserCreatingChanges, user_deleting, user_purging,
};
use pqauth_core::ports::BoxFuture;
use pqauth_core::session::{AuthMethod, Strength};
use pqauth_core::sign_in::SignInOutcome;
use pqauth_core::user::User;
use pqauth_core::users::{NewUser, SignUpMode, SignUpSource, create_user};
use pqauth_core::{AuthError, Caller, ErrorCode};
use pqauth_crypto::token::TokenKind;
use pqauth_testkit::{MemoryEventSink, now_or_never};
use pqauth_types::{Email, UserId};
use world::World;

/// What the test hooks do.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Act {
    #[default]
    Continue,
    Refuse,
    Fail,
    Hang,
}

/// Hooks that do `act` at `point`, and keep the `Debug` text of each view that they receive.
#[derive(Clone, Default)]
struct TestHooks {
    point: Option<HookName>,
    act: Act,
    rename: Option<String>,
    seen: Arc<Mutex<Vec<String>>>,
}

impl TestHooks {
    fn at(point: HookName, act: Act) -> Self {
        Self {
            point: Some(point),
            act,
            ..Self::default()
        }
    }

    fn answer<T: Default + Send + 'static>(
        &self,
        point: HookName,
        view: String,
        value: T,
    ) -> BoxFuture<'static, Result<HookDecision<T>, HookError>> {
        self.seen.lock().unwrap().push(view);
        let act = if self.point == Some(point) {
            self.act
        } else {
            Act::Continue
        };
        match act {
            Act::Continue => Box::pin(async move { Ok(HookDecision::Continue(value)) }),
            Act::Refuse => Box::pin(async {
                Ok(HookDecision::Refuse(Refusal::PermissionDenied(
                    "A rule of the application.".into(),
                )))
            }),
            Act::Fail => Box::pin(async { Err(HookError) }),
            Act::Hang => Box::pin(core::future::pending()),
        }
    }
}

impl Hooks for TestHooks {
    fn user_creating<'a>(
        &'a self,
        user: &'a UserCreating,
    ) -> BoxFuture<'a, Result<HookDecision<UserCreatingChanges>, HookError>> {
        let changes = UserCreatingChanges {
            name: self.rename.clone(),
        };
        self.answer(HookName::UserCreating, format!("{user:?}"), changes)
    }

    fn sign_in_completing<'a>(
        &'a self,
        sign_in: &'a SignInCompleting,
    ) -> BoxFuture<'a, Result<HookDecision, HookError>> {
        self.answer(HookName::SignInCompleting, format!("{sign_in:?}"), ())
    }

    fn session_creating<'a>(
        &'a self,
        session: &'a SessionCreating,
    ) -> BoxFuture<'a, Result<HookDecision, HookError>> {
        self.answer(HookName::SessionCreating, format!("{session:?}"), ())
    }

    fn user_deleting<'a>(
        &'a self,
        user: &'a User,
    ) -> BoxFuture<'a, Result<HookDecision, HookError>> {
        self.answer(HookName::UserDeleting, format!("{user:?}"), ())
    }

    fn user_purging(&self, user: UserId) -> BoxFuture<'_, Result<HookDecision, HookError>> {
        self.answer(HookName::UserPurging, format!("{user:?}"), ())
    }
}

fn ada() -> NewUser {
    NewUser {
        email: Some(Email::new("ada@example.com")),
        email_verified: false,
        name: Some(String::from("Ada")),
    }
}

fn create(world: &World) -> Result<User, AuthError> {
    now_or_never(create_user(
        &world.cx(Caller::default()),
        ada(),
        SignUpSource::SignUp,
    ))
    .unwrap()
}

fn sign_in(world: &World, user: UserId) -> Result<SignInOutcome, AuthError> {
    let attempt = Authenticated::new(user).method(AuthMethod::EmailLink, Strength::Symmetric);
    world.complete(&world.cx(Caller::default()), attempt)
}

#[test]
fn arc_8_a_user_creating_hook_can_reject_a_sign_up() {
    let hooks = TestHooks::at(HookName::UserCreating, Act::Refuse);
    let world = World::with(|builder| builder.hooks(hooks));
    assert_eq!(
        create(&world).unwrap_err().code(),
        ErrorCode::PermissionDenied
    );
    let again = World::new();
    assert!(create(&again).is_ok());
}

/// A `user_creating` hook that refuses with `refusal`.
struct RefusingHooks(Refusal);

impl Hooks for RefusingHooks {
    fn user_creating<'a>(
        &'a self,
        user: &'a UserCreating,
    ) -> BoxFuture<'a, Result<HookDecision<UserCreatingChanges>, HookError>> {
        let _ = user;
        let refusal = self.0.clone();
        Box::pin(async move { Ok(HookDecision::Refuse(refusal)) })
    }
}

#[test]
fn arc_8_each_refusal_of_a_hook_gives_its_code_and_its_detail() {
    let cases = [
        (
            Refusal::PermissionDenied("A rule of the application.".into()),
            ErrorCode::PermissionDenied,
        ),
        (
            Refusal::ValidationFailed("The name is not accepted.".into()),
            ErrorCode::ValidationFailed,
        ),
        (
            Refusal::SignUpNotPermitted("No account for this domain.".into()),
            ErrorCode::SignUpNotPermitted,
        ),
        (
            Refusal::AccountDisabled("The application blocks the account.".into()),
            ErrorCode::AccountDisabled,
        ),
    ];
    for (refusal, code) in cases {
        let detail = refusal.detail().to_owned();
        assert_eq!(refusal.code(), code);
        let world = World::with(|builder| builder.hooks(RefusingHooks(refusal)));
        let error = create(&world).unwrap_err();
        assert_eq!(error.code(), code);
        assert_eq!(error.detail(), Some(detail.as_str()));
    }
}

#[test]
fn arc_8_a_user_creating_hook_can_set_the_display_name() {
    let hooks = TestHooks {
        rename: Some(String::from("Ada L.")),
        ..TestHooks::default()
    };
    let world = World::with(|builder| builder.hooks(hooks));
    let user = create(&world).unwrap();
    assert_eq!(user.name.as_deref(), Some("Ada L."));
}

#[test]
fn arc_13_the_user_creating_hook_runs_after_the_mode_check() {
    let hooks = TestHooks::default();
    let seen = hooks.seen.clone();
    let world = World::with(|builder| builder.sign_up_mode(SignUpMode::Closed).hooks(hooks));
    assert_eq!(
        create(&world).unwrap_err().code(),
        ErrorCode::SignUpNotPermitted
    );
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn arc_8_a_sign_in_completing_hook_can_block_a_sign_in() {
    let hooks = TestHooks::at(HookName::SignInCompleting, Act::Refuse);
    let world = World::with(|builder| builder.hooks(hooks));
    let user = world.user(1);
    let error = sign_in(&world, user).unwrap_err();
    assert_eq!(error.code(), ErrorCode::PermissionDenied);
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn arc_8_a_session_creating_hook_can_block_a_new_session() {
    let hooks = TestHooks::at(HookName::SessionCreating, Act::Refuse);
    let world = World::with(|builder| builder.hooks(hooks));
    let user = world.user(1);
    assert!(sign_in(&world, user).is_err());
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn arc_8_a_failed_hook_stops_the_operation_with_hook_unavailable_and_emits_an_event() {
    let sink = MemoryEventSink::new();
    let hooks = TestHooks::at(HookName::SignInCompleting, Act::Fail);
    let world = World::with(|builder| builder.hooks(hooks).event_sink(sink.clone()));
    let user = world.user(1);
    let error = sign_in(&world, user).unwrap_err();
    assert_eq!(error.code(), ErrorCode::HookUnavailable);
    assert_eq!(world.ports.store.session_count(user), 0);
    let failed = sink
        .events()
        .into_iter()
        .find(|event| event.kind == EventKind::HookFailed(HookName::SignInCompleting))
        .unwrap();
    assert_eq!(failed.outcome, Outcome::Failure);
}

/// Polls `future` one time.
fn poll_once<F: Future>(future: core::pin::Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

#[test]
fn arc_8_a_hook_that_does_not_answer_in_2_seconds_stops_the_operation() {
    let hooks = TestHooks::at(HookName::UserCreating, Act::Hang);
    let world = World::with(|builder| builder.hooks(hooks));
    let cx = world.cx(Caller::default());
    let mut future = pin!(create_user(&cx, ada(), SignUpSource::SignUp));
    assert!(poll_once(future.as_mut()).is_pending());
    world.advance(Duration::from_millis(1_999));
    assert!(poll_once(future.as_mut()).is_pending());
    world.advance(Duration::from_millis(1));
    let Poll::Ready(Err(error)) = poll_once(future.as_mut()) else {
        panic!("the time limit did not stop the hook");
    };
    assert_eq!(error.code(), ErrorCode::HookUnavailable);
}

#[test]
fn arc_8_the_application_can_change_the_time_limit_of_a_hook() {
    let hooks = TestHooks::at(HookName::UserCreating, Act::Hang);
    let world = World::with(|builder| {
        builder
            .hooks(hooks)
            .hook_time_limit(Duration::from_millis(500))
    });
    let cx = world.cx(Caller::default());
    let mut future = pin!(create_user(&cx, ada(), SignUpSource::SignUp));
    assert!(poll_once(future.as_mut()).is_pending());
    world.advance(Duration::from_millis(500));
    assert!(matches!(poll_once(future.as_mut()), Poll::Ready(Err(_))));
}

#[test]
fn arc_8_the_user_deleting_and_user_purging_hooks_can_block_the_operation() {
    let world =
        World::with(|builder| builder.hooks(TestHooks::at(HookName::UserDeleting, Act::Refuse)));
    let user = world.user(1);
    let found = now_or_never(world.auth.store().find_user(user))
        .unwrap()
        .unwrap()
        .unwrap();
    let cx = world.cx(Caller::default());
    let error = now_or_never(user_deleting(&cx, &found))
        .unwrap()
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::PermissionDenied);
    assert!(now_or_never(user_purging(&cx, user)).unwrap().is_ok());
    let world =
        World::with(|builder| builder.hooks(TestHooks::at(HookName::UserPurging, Act::Fail)));
    let cx = world.cx(Caller::default());
    let error = now_or_never(user_purging(&cx, user)).unwrap().unwrap_err();
    assert_eq!(error.code(), ErrorCode::HookUnavailable);
}

#[test]
fn arc_8_no_hook_receives_a_password_a_token_or_key_material() {
    let hooks = TestHooks::default();
    let seen = hooks.seen.clone();
    let world = World::with(|builder| builder.feature(world::TwoFactor).hooks(hooks));
    create(&world).unwrap();
    let user = world.user(1);
    world.signed_in_with_factor(user);
    let text = seen.lock().unwrap().join("\n");
    assert!(text.contains("SessionCreating"));
    assert!(text.contains("SignInCompleting"));
    for kind in TokenKind::ALL {
        assert!(!text.contains(kind.prefix()), "{}", kind.prefix());
    }
}

#[test]
fn arc_12_the_user_creating_hook_and_the_user_created_event_give_the_user_to_the_application() {
    let sink = MemoryEventSink::new();
    let hooks = TestHooks::default();
    let seen = hooks.seen.clone();
    let world = World::with(|builder| builder.hooks(hooks).event_sink(sink.clone()));
    let user = create(&world).unwrap();
    assert!(seen.lock().unwrap()[0].contains("ada@example.com"));
    let created = sink.events().pop().unwrap();
    assert_eq!(created.kind, EventKind::UserCreated);
    assert_eq!(created.subject, Some(user.id.into()));
}

#[test]
fn arc_8_a_sign_in_that_a_hook_stops_emits_a_failed_sign_in() {
    let cases = [
        (HookName::SignInCompleting, Act::Refuse),
        (HookName::SessionCreating, Act::Refuse),
        (HookName::SignInCompleting, Act::Fail),
        (HookName::SessionCreating, Act::Fail),
    ];
    for (point, act) in cases {
        let sink = MemoryEventSink::new();
        let hooks = TestHooks::at(point, act);
        let world = World::with(|builder| builder.hooks(hooks).event_sink(sink.clone()));
        let user = world.user(1);
        sign_in(&world, user).unwrap_err();
        let failed: Vec<_> = sink
            .events()
            .into_iter()
            .filter(|event| event.kind == EventKind::SignIn)
            .collect();
        assert_eq!(failed.len(), 1, "{point:?}");
        assert_eq!(failed[0].outcome, Outcome::Failure);
        assert_eq!(failed[0].subject, Some(user.into()));
        assert_eq!(failed[0].method, Some(AuthMethod::EmailLink));
    }
}
