//! The two limits on wrong answers to a second factor, for requests at the same time
//! (TFA-7).
//!
//! The kernel reserves one attempt before a verifier examines an answer. Only a wrong
//! answer stays counted. The verifier double of this file holds each answer until the
//! test releases it. Thus the test starts many answers before the first one completes.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use pqauth_core::contracts::{
    Authenticated, Contracts, FactorKind, FactorVerifier, GateDecision, SignInGate,
};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::limits::{Limit, RateLimits};
use pqauth_core::operation::OperationId;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::sign_in::{VerifyChallengeInput, verify_challenge};
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_types::{ChallengeId, UserId};
use world::{World, caller_with_binding, pending_challenge};

/// The result that the verifier double gives when the test releases an answer.
#[derive(Clone, Copy)]
enum Outcome {
    Wrong,
    Correct,
    /// An error of the server, for example a store that is not available.
    ServerError,
}

/// The verifier double: it counts the answers that it examines, and holds each answer
/// until the test releases it.
#[derive(Clone)]
struct Held {
    examined: Arc<AtomicUsize>,
    released: Arc<AtomicBool>,
    outcome: Arc<Mutex<Outcome>>,
}

impl Held {
    fn new(outcome: Outcome) -> Self {
        Self {
            examined: Arc::default(),
            released: Arc::default(),
            outcome: Arc::new(Mutex::new(outcome)),
        }
    }

    fn set(&self, outcome: Outcome) {
        *self.outcome.lock().unwrap_or_else(PoisonError::into_inner) = outcome;
    }

    fn examined(&self) -> usize {
        self.examined.load(Ordering::SeqCst)
    }
}

/// A future that is pending until the flag is set.
struct Until(Arc<AtomicBool>);

impl Future for Until {
    type Output = ();

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        if self.0.load(Ordering::SeqCst) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

impl FactorVerifier for Held {
    fn kind(&self) -> FactorKind {
        FactorKind::Totp
    }

    fn verify<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
        _challenge: Option<ChallengeId>,
        _answer: RawInput<'a>,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        self.examined.fetch_add(1, Ordering::SeqCst);
        let released = Arc::clone(&self.released);
        let outcome = Arc::clone(&self.outcome);
        Box::pin(async move {
            Until(released).await;
            match *outcome.lock().unwrap_or_else(PoisonError::into_inner) {
                Outcome::Wrong => Err(AuthError::new(ErrorCode::InvalidCredentials)),
                Outcome::Correct => Ok(()),
                Outcome::ServerError => Err(AuthError::new(ErrorCode::Internal)),
            }
        })
    }
}

impl SignInGate for Held {
    fn check<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _attempt: &'a Authenticated,
    ) -> BoxFuture<'a, Result<GateDecision, AuthError>> {
        Box::pin(async { Ok(GateDecision::Challenge(vec![FactorKind::Totp])) })
    }
}

impl Feature for Held {
    fn id(&self) -> FeatureId {
        FeatureId::TwoFactor
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.sign_in_gate(Arc::new(self.clone()));
        reg.factor_verifier(Arc::new(self.clone()));
    }

    fn call<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _op: OperationId,
        _input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        Box::pin(async { Err(AuthError::new(ErrorCode::NotFound)) })
    }
}

/// A world with the verifier double and limits by address and by identifier that do not
/// stop the requests of a test.
fn world(held: &Held) -> World {
    let held = held.clone();
    World::with(move |builder| {
        builder.feature(held).rate_limits(RateLimits {
            credential: Limit::new(1000, Duration::from_mins(1)),
            identifier: Limit::new(1000, Duration::from_mins(1)),
            ..RateLimits::default()
        })
    })
}

fn totp() -> VerifyChallengeInput {
    VerifyChallengeInput {
        method: FactorKind::Totp,
        token: None,
    }
}

/// Starts `count` answers to new or given challenges of `user` at the same time: the test
/// polls each answer one time before it releases the verifier. Then it completes each
/// answer and gives the results.
fn at_the_same_time(
    world: &World,
    held: &Held,
    challenges: &[(ChallengeId, String)],
    count: usize,
) -> Vec<Result<(), ErrorCode>> {
    let input = totp();
    let cxs: Vec<_> = (0..count)
        .map(|n| {
            let (_, binding) = &challenges[n % challenges.len()];
            world.cx(caller_with_binding(binding))
        })
        .collect();
    let mut answers: Vec<_> = cxs
        .iter()
        .enumerate()
        .map(|(n, cx)| {
            let (id, _) = challenges[n % challenges.len()];
            Box::pin(verify_challenge(cx, id, &input, RawInput { body: b"{}" }))
        })
        .collect();
    let mut context = Context::from_waker(Waker::noop());
    let mut results: Vec<Option<Result<(), ErrorCode>>> = vec![None; count];
    for (n, answer) in answers.iter_mut().enumerate() {
        if let Poll::Ready(result) = answer.as_mut().poll(&mut context) {
            results[n] = Some(result.map(|_| ()).map_err(|error| error.code()));
        }
    }
    held.released.store(true, Ordering::SeqCst);
    for (n, answer) in answers.iter_mut().enumerate() {
        if results[n].is_none() {
            let Poll::Ready(result) = answer.as_mut().poll(&mut context) else {
                panic!("an answer did not complete");
            };
            results[n] = Some(result.map(|_| ()).map_err(|error| error.code()));
        }
    }
    held.released.store(false, Ordering::SeqCst);
    results.into_iter().map(Option::unwrap).collect()
}

fn challenges(world: &World, user: UserId, count: usize) -> Vec<(ChallengeId, String)> {
    (0..count)
        .map(|_| {
            let (id, binding, _) = pending_challenge(world, user);
            (id, binding)
        })
        .collect()
}

#[test]
fn tfa_7_answers_at_the_same_time_examine_at_most_five_answers_of_one_challenge() {
    let held = Held::new(Outcome::Wrong);
    let world = world(&held);
    let user = world.user(1);
    let one = challenges(&world, user, 1);
    let results = at_the_same_time(&world, &held, &one, 20);
    assert_eq!(held.examined(), 5);
    let wrong = results
        .iter()
        .filter(|result| **result == Err(ErrorCode::InvalidCredentials))
        .count();
    assert_eq!(wrong, 5, "{results:?}");
    assert!(
        results
            .iter()
            .all(|result| result.is_err_and(|code| code != ErrorCode::Internal)),
        "{results:?}"
    );
}

#[test]
fn tfa_7_answers_at_the_same_time_examine_at_most_ten_answers_of_one_user() {
    let held = Held::new(Outcome::Wrong);
    let world = world(&held);
    let user = world.user(1);
    let many = challenges(&world, user, 6);
    at_the_same_time(&world, &held, &many, 30);
    assert_eq!(held.examined(), 10);
    // The user is locked. A new challenge examines no answer.
    let next = challenges(&world, user, 1);
    held.set(Outcome::Correct);
    let results = at_the_same_time(&world, &held, &next, 1);
    assert_eq!(results, [Err(ErrorCode::RateLimited)]);
    assert_eq!(held.examined(), 10);
}

#[test]
fn tfa_7_a_correct_answer_gives_the_reserved_attempt_back() {
    let held = Held::new(Outcome::Correct);
    let world = world(&held);
    let user = world.user(1);
    // Twelve sign-ins with a correct answer use no attempt of the user.
    for _ in 0..12 {
        let one = challenges(&world, user, 1);
        assert_eq!(at_the_same_time(&world, &held, &one, 1), [Ok(())]);
    }
    held.set(Outcome::Wrong);
    let many = challenges(&world, user, 2);
    at_the_same_time(&world, &held, &many, 10);
    assert_eq!(held.examined(), 22);
}

#[test]
fn tfa_7_a_server_error_does_not_count_and_is_not_a_wrong_answer() {
    let held = Held::new(Outcome::ServerError);
    let world = world(&held);
    let user = world.user(1);
    let one = challenges(&world, user, 1);
    for _ in 0..12 {
        let results = at_the_same_time(&world, &held, &one, 1);
        assert_eq!(results, [Err(ErrorCode::Internal)]);
    }
    let (id, _) = one[0];
    assert_eq!(world.ports.store.challenge(id).unwrap().attempts, 0);
    held.set(Outcome::Correct);
    assert_eq!(at_the_same_time(&world, &held, &one, 1), [Ok(())]);
}

#[test]
fn tfa_7_the_reservation_does_not_take_the_fifth_answer_from_the_user() {
    let held = Held::new(Outcome::Wrong);
    let world = world(&held);
    let user = world.user(1);
    let one = challenges(&world, user, 1);
    for _ in 0..4 {
        assert_eq!(
            at_the_same_time(&world, &held, &one, 1),
            [Err(ErrorCode::InvalidCredentials)]
        );
    }
    held.set(Outcome::Correct);
    assert_eq!(at_the_same_time(&world, &held, &one, 1), [Ok(())]);
}

#[test]
fn tfa_7_the_lock_uses_the_fixed_values_and_not_the_password_lock() {
    use pqauth_core::limits::LockPolicy;

    let held = Held::new(Outcome::Wrong);
    let feature = held.clone();
    let world = World::with(move |builder| {
        builder.feature(feature).rate_limits(RateLimits {
            credential: Limit::new(1000, Duration::from_mins(1)),
            identifier: Limit::new(1000, Duration::from_mins(1)),
            lock: LockPolicy {
                failures: 2,
                window: Duration::from_mins(1),
                duration: Duration::from_mins(1),
            },
            ..RateLimits::default()
        })
    });
    let user = world.user(1);
    for _ in 0..10 {
        let one = challenges(&world, user, 1);
        assert_eq!(
            at_the_same_time(&world, &held, &one, 1),
            [Err(ErrorCode::InvalidCredentials)]
        );
    }
    held.set(Outcome::Correct);
    let one = challenges(&world, user, 1);
    let (id, binding) = &one[0];
    let cx = world.cx(caller_with_binding(binding));
    let input = totp();
    let error =
        pqauth_testkit::now_or_never(verify_challenge(&cx, *id, &input, RawInput { body: b"{}" }))
            .unwrap()
            .unwrap_err();
    assert_eq!(error.code(), ErrorCode::RateLimited);
    assert_eq!(error.retry_after(), Some(Duration::from_mins(15)));
}
