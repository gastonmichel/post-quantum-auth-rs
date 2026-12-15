//! The limits on the answers to a second factor, for requests at the same time (TFA-7).
//!
//! The kernel counts each answer before a verifier examines it, and gives no attempt back.
//! The verifier double of this file holds each answer until the test releases it. Thus the
//! test starts many answers before the first one completes. The counter double stops each
//! request before each counter operation. Thus the test selects the interleaving.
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
use pqauth_core::events::EventKind;
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::limits::{Limit, RateLimits};
use pqauth_core::operation::OperationId;
use pqauth_core::ports::{BoxFuture, Counted, KeyValue, KvError};
use pqauth_core::route::Route;
use pqauth_core::sessions::{ReauthenticateInput, reauthenticate};
use pqauth_core::sign_in::{VerifyChallengeInput, verify_challenge};
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_testkit::{MemoryEventSink, MemoryKeyValue, TestPorts};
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
        answer: RawInput<'a>,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        self.examined.fetch_add(1, Ordering::SeqCst);
        let released = Arc::clone(&self.released);
        let outcome = Arc::clone(&self.outcome);
        Box::pin(async move {
            Until(released).await;
            let set = *outcome.lock().unwrap_or_else(PoisonError::into_inner);
            let outcome = match answer.body {
                WRONG => Outcome::Wrong,
                CORRECT => Outcome::Correct,
                _ => set,
            };
            match outcome {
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
        trust_device: false,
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

/// The outcome of one answer for the verifier double. The body `{}` takes the outcome of
/// [`Held::set`].
const WRONG: &[u8] = b"wrong";
const CORRECT: &[u8] = b"correct";

/// A counter store that obeys the contract of the `KeyValue` port. Each operation on a
/// counter of the second factor is atomic, and waits one time before it starts. Thus each
/// poll of a request does exactly one counter operation, and the test selects the sequence.
struct Gated {
    inner: MemoryKeyValue,
    armed: Arc<AtomicBool>,
}

/// A future that is pending one time.
struct OneTurn(bool);

impl Future for OneTurn {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        if core::mem::replace(&mut self.0, false) {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    }
}

impl Gated {
    fn turn(&self, key: &str) -> OneTurn {
        let counts = key.contains("second-factor") || key.contains("challenge-answers");
        OneTurn(counts && self.armed.load(Ordering::SeqCst))
    }
}

impl KeyValue for Gated {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, KvError>> {
        Box::pin(async move {
            self.turn(key).await;
            self.inner.get(key).await
        })
    }

    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        ttl: Duration,
    ) -> BoxFuture<'a, Result<(), KvError>> {
        Box::pin(async move {
            self.turn(key).await;
            self.inner.set(key, value, ttl).await
        })
    }

    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), KvError>> {
        Box::pin(async move {
            self.turn(key).await;
            self.inner.delete(key).await
        })
    }

    fn increment<'a>(
        &'a self,
        key: &'a str,
        window: Duration,
    ) -> BoxFuture<'a, Result<Counted, KvError>> {
        Box::pin(async move {
            self.turn(key).await;
            self.inner.increment(key, window).await
        })
    }
}

/// A world with the counter double, the verifier double and an event sink.
struct Race {
    world: World,
    held: Held,
    sink: MemoryEventSink,
    armed: Arc<AtomicBool>,
    user: UserId,
}

impl Race {
    /// The verifier examines an answer at once. The counter double does not stop a request
    /// before [`Race::arm`].
    fn new() -> Self {
        let held = Held::new(Outcome::Wrong);
        held.released.store(true, Ordering::SeqCst);
        let sink = MemoryEventSink::new();
        let armed: Arc<AtomicBool> = Arc::default();
        let ports = TestPorts::new();
        let counters = Gated {
            inner: MemoryKeyValue::new(Arc::new(ports.clock.clone())),
            armed: Arc::clone(&armed),
        };
        let (feature, events) = (held.clone(), sink.clone());
        let world = World::with_ports(ports, move |builder| {
            builder
                .feature(feature)
                .event_sink(events)
                .key_value(counters)
                .rate_limits(RateLimits {
                    credential: Limit::new(1000, Duration::from_mins(1)),
                    identifier: Limit::new(1000, Duration::from_mins(1)),
                    ..RateLimits::default()
                })
        });
        let user = world.user(1);
        Self {
            world,
            held,
            sink,
            armed,
            user,
        }
    }

    fn arm(&self) {
        self.armed.store(true, Ordering::SeqCst);
    }

    fn challenges(&self, count: usize) -> Vec<(ChallengeId, String)> {
        challenges(&self.world, self.user, count)
    }

    /// Gives `count` wrong answers, one after the other, each to a new challenge.
    fn wrong_answers(&self, count: usize) {
        for _ in 0..count {
            assert_eq!(self.answer(WRONG), Err(ErrorCode::InvalidCredentials));
        }
    }

    /// Answers a new challenge with `body`.
    fn answer(&self, body: &'static [u8]) -> Result<(), ErrorCode> {
        self.answer_to(&self.challenges(1)[0], body)
            .map_err(|error| error.code())
    }

    fn answer_to(
        &self,
        (id, binding): &(ChallengeId, String),
        body: &'static [u8],
    ) -> Result<(), AuthError> {
        let cx = self.world.cx(caller_with_binding(binding));
        pqauth_testkit::now_or_never(verify_challenge(&cx, *id, &totp(), RawInput { body }))
            .unwrap()
            .map(|_| ())
    }

    /// Starts one answer for each body, to the challenges in sequence, and calls `run`.
    fn with_answers<T>(
        &self,
        challenges: &[(ChallengeId, String)],
        bodies: &[&'static [u8]],
        run: impl FnOnce(&mut Requests<'_>) -> T,
    ) -> T {
        let input = totp();
        let cxs: Vec<_> = (0..bodies.len())
            .map(|n| {
                let (_, binding) = &challenges[n % challenges.len()];
                self.world.cx(caller_with_binding(binding))
            })
            .collect();
        let requests = cxs.iter().zip(bodies).enumerate().map(|(n, (cx, body))| {
            let (id, _) = challenges[n % challenges.len()];
            let answer = verify_challenge(cx, id, &input, RawInput { body });
            let request: Request<'_> =
                Box::pin(async { answer.await.map(|_| ()).map_err(|error| error.code()) });
            request
        });
        run(&mut Requests::new(requests))
    }

    /// Starts `count` step-ups of one session with a wrong code, and calls `run` (SES-5).
    fn with_step_ups<T>(
        &self,
        token: &str,
        count: usize,
        run: impl FnOnce(&mut Requests<'_>) -> T,
    ) -> T {
        let input = ReauthenticateInput {
            method: FactorKind::Totp,
        };
        let cxs: Vec<_> = (0..count)
            .map(|_| self.world.cx_with_token(token))
            .collect();
        let requests = cxs.iter().map(|cx| {
            let answer = reauthenticate(cx, &input, RawInput { body: WRONG });
            let request: Request<'_> =
                Box::pin(async { answer.await.map(|_| ()).map_err(|error| error.code()) });
            request
        });
        run(&mut Requests::new(requests))
    }

    /// Gives the token of a session of the user. Then the windows of the counters end.
    fn session(&self) -> String {
        self.held.set(Outcome::Correct);
        let token = self.world.signed_in_with_factor(self.user);
        self.held.set(Outcome::Wrong);
        self.world.advance(Duration::from_mins(15));
        self.held.examined.store(0, Ordering::SeqCst);
        token
    }

    /// Gives the count of the lock events and the count of the notices to the user.
    fn locks(&self) -> (usize, usize) {
        while self.world.ports.spawner.run_until_idle() > 0 {}
        let events = self
            .sink
            .events()
            .into_iter()
            .filter(|event| event.kind == EventKind::SecondFactorLocked)
            .count();
        let notices = self
            .world
            .ports
            .outbox
            .messages()
            .into_iter()
            .filter(|message| message.type_name() == "SecondFactorAttempts")
            .count();
        (events, notices)
    }
}

type Request<'a> = Pin<Box<dyn Future<Output = Result<(), ErrorCode>> + 'a>>;

/// Requests at the same time. The test selects the request that continues.
struct Requests<'a> {
    open: Vec<Option<Request<'a>>>,
    results: Vec<Option<Result<(), ErrorCode>>>,
}

impl<'a> Requests<'a> {
    fn new(requests: impl Iterator<Item = Request<'a>>) -> Self {
        let open: Vec<_> = requests.map(Some).collect();
        Self {
            results: vec![None; open.len()],
            open,
        }
    }

    /// Continues the request `n` to its next stop. Gives `true` if it is complete.
    fn step(&mut self, n: usize) -> bool {
        let Some(request) = &mut self.open[n] else {
            return true;
        };
        let mut context = Context::from_waker(Waker::noop());
        if let Poll::Ready(result) = request.as_mut().poll(&mut context) {
            self.results[n] = Some(result);
            self.open[n] = None;
        }
        self.open[n].is_none()
    }

    fn finish(&mut self, n: usize) {
        while !self.step(n) {}
    }

    /// Continues the requests until each one is complete. `select` gets the count of the
    /// open requests and gives the one that continues.
    fn run(&mut self, select: &mut dyn FnMut(usize) -> usize) {
        loop {
            let open: Vec<usize> = (0..self.open.len())
                .filter(|n| self.open[*n].is_some())
                .collect();
            if open.is_empty() {
                return;
            }
            self.step(open[select(open.len())]);
        }
    }

    fn count(&self, result: Result<(), ErrorCode>) -> usize {
        self.results
            .iter()
            .filter(|found| **found == Some(result))
            .count()
    }
}

/// Calls `scenario` one time for each sequence of selections. Gives the count of the calls.
fn each_interleaving(scenario: impl Fn(&mut dyn FnMut(usize) -> usize)) -> usize {
    let mut path: Vec<(usize, usize)> = Vec::new();
    let mut calls = 0;
    loop {
        let mut depth = 0;
        scenario(&mut |options| {
            if depth == path.len() {
                path.push((0, options));
            }
            depth += 1;
            path[depth - 1].0
        });
        calls += 1;
        while let Some((selected, options)) = path.pop() {
            if selected + 1 < options {
                path.push((selected + 1, options));
                break;
            }
        }
        if path.is_empty() {
            return calls;
        }
    }
}

/// Calls `scenario` with 100 different fixed sequences of selections (xorshift).
fn many_interleavings(scenario: impl Fn(&mut dyn FnMut(usize) -> usize)) {
    for seed in 1..=100_u64 {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        scenario(&mut |options| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state % u64::try_from(options).unwrap()).unwrap()
        });
    }
}

#[test]
fn tfa_7_a_request_that_waits_after_its_increment_is_not_a_sixth_examined_answer() {
    let race = Race::new();
    let one = race.challenges(1);
    race.arm();
    race.with_answers(&one, &[WRONG; 7], |requests| {
        // Each poll does one counter operation: the read of the lock, then the increment of
        // the challenge. The requests 0 to 4 take the five attempts and wait.
        for n in 0..5 {
            for _ in 0..3 {
                requests.step(n);
            }
        }
        // A increments to 6 and waits. B increments to 7 and completes. Then A continues.
        for _ in 0..3 {
            requests.step(5);
        }
        requests.finish(6);
        requests.finish(5);
        for n in 0..5 {
            requests.finish(n);
        }
        assert_eq!(race.held.examined(), 5);
        assert_eq!(requests.count(Err(ErrorCode::InvalidCredentials)), 5);
        assert_eq!(requests.count(Err(ErrorCode::ChallengeConsumed)), 2);
    });
}

#[test]
fn tfa_7_each_interleaving_examines_at_most_five_answers_of_one_challenge() {
    // Three answers are used. Four answers come at the same time for the two that remain.
    let calls = each_interleaving(|select| {
        let race = Race::new();
        let one = race.challenges(1);
        for _ in 0..3 {
            race.answer_to(&one[0], WRONG).unwrap_err();
        }
        race.arm();
        race.with_answers(&one, &[WRONG; 4], |requests| {
            // Each request read the lock and waits before the increment of the challenge.
            for n in 0..4 {
                requests.step(n);
                requests.step(n);
            }
            requests.run(select);
            assert_eq!(race.held.examined(), 5);
            assert_eq!(requests.count(Err(ErrorCode::InvalidCredentials)), 2);
            assert_eq!(requests.count(Err(ErrorCode::ChallengeConsumed)), 2);
        });
    });
    assert!(calls > 100, "{calls}");
}

#[test]
fn tfa_7_each_interleaving_examines_at_most_ten_answers_of_one_user() {
    // Nine answers are used. Three answers to three challenges come at the same time.
    let calls = each_interleaving(|select| {
        let race = Race::new();
        race.wrong_answers(9);
        let three = race.challenges(3);
        race.arm();
        race.with_answers(&three, &[WRONG; 3], |requests| {
            for n in 0..3 {
                requests.step(n);
                requests.step(n);
            }
            requests.run(select);
            assert_eq!(race.held.examined(), 10);
            assert_eq!(requests.count(Err(ErrorCode::InvalidCredentials)), 1);
            assert_eq!(requests.count(Err(ErrorCode::RateLimited)), 2);
        });
        assert_eq!(race.locks(), (1, 1));
    });
    assert!(calls > 100, "{calls}");
}

#[test]
fn tfa_7_ses_5_each_interleaving_of_step_ups_examines_at_most_ten_answers_of_one_user() {
    // Eight answers are used. Four step-ups come at the same time for the two that remain.
    let calls = each_interleaving(|select| {
        let race = Race::new();
        let token = race.session();
        race.wrong_answers(8);
        race.arm();
        race.with_step_ups(&token, 4, |requests| {
            for n in 0..4 {
                requests.step(n);
                requests.step(n);
            }
            requests.run(select);
            assert_eq!(race.held.examined(), 10);
            assert_eq!(requests.count(Err(ErrorCode::InvalidCredentials)), 2);
            assert_eq!(requests.count(Err(ErrorCode::RateLimited)), 2);
        });
        assert_eq!(race.locks(), (1, 1));
    });
    assert!(calls > 100, "{calls}");
}

#[test]
fn tfa_7_many_parallel_answers_stay_in_the_limits_of_the_challenge_and_of_the_user() {
    many_interleavings(|select| {
        let race = Race::new();
        let one = race.challenges(1);
        race.arm();
        race.with_answers(&one, &[WRONG; 20], |requests| {
            requests.run(select);
            assert_eq!(race.held.examined(), 5);
        });
        assert_eq!(race.locks(), (0, 0));
    });
    many_interleavings(|select| {
        let race = Race::new();
        let six = race.challenges(6);
        race.arm();
        race.with_answers(&six, &[WRONG; 30], |requests| {
            requests.run(select);
            assert_eq!(race.held.examined(), 10);
        });
        assert_eq!(race.locks(), (1, 1));
    });
}

#[test]
fn tfa_7_correct_answers_use_the_attempts_of_the_user_and_start_no_lock() {
    let race = Race::new();
    for _ in 0..10 {
        assert_eq!(race.answer(CORRECT), Ok(()));
    }
    race.world.advance(Duration::from_mins(5));
    let error = race.answer_to(&race.challenges(1)[0], CORRECT).unwrap_err();
    assert_eq!(error.code(), ErrorCode::RateLimited);
    assert_eq!(error.retry_after(), Some(Duration::from_mins(10)));
    assert_eq!(race.held.examined(), 10);
    assert_eq!(race.locks(), (0, 0));
    race.world.advance(Duration::from_mins(10));
    assert_eq!(race.answer(CORRECT), Ok(()));
}

#[test]
fn tfa_7_server_errors_use_the_attempts_and_are_not_wrong_answers() {
    let race = Race::new();
    race.held.set(Outcome::ServerError);
    for one in &race.challenges(2) {
        for _ in 0..5 {
            let error = race.answer_to(one, b"{}").unwrap_err();
            assert_eq!(error.code(), ErrorCode::Internal);
        }
        assert_eq!(race.world.ports.store.challenge(one.0).unwrap().attempts, 0);
        let error = race.answer_to(one, CORRECT).unwrap_err();
        assert_eq!(error.code(), ErrorCode::ChallengeConsumed);
    }
    assert_eq!(race.answer(CORRECT), Err(ErrorCode::RateLimited));
    assert_eq!(race.held.examined(), 10);
    assert_eq!(race.locks(), (0, 0));
    // The server errors are not in the count of the wrong answers.
    race.world.advance(Duration::from_mins(15));
    race.wrong_answers(9);
    assert_eq!(race.locks(), (0, 0));
    race.wrong_answers(1);
    assert_eq!(race.locks(), (1, 1));
}

#[test]
fn tfa_7_the_lock_stays_after_the_window_of_the_counters_ends() {
    let race = Race::new();
    race.wrong_answers(1);
    race.world.advance(Duration::from_mins(14));
    race.wrong_answers(8);
    assert_eq!(race.locks(), (0, 0));
    race.wrong_answers(1);
    assert_eq!(race.locks(), (1, 1));
    // The windows of the counters started 16 minutes ago. The lock started 2 minutes ago.
    race.world.advance(Duration::from_mins(2));
    let error = race.answer_to(&race.challenges(1)[0], CORRECT).unwrap_err();
    assert_eq!(error.code(), ErrorCode::RateLimited);
    assert_eq!(error.retry_after(), Some(Duration::from_mins(13)));
    assert_eq!(race.held.examined(), 10);
    race.world.advance(Duration::from_mins(13));
    assert_eq!(race.answer(CORRECT), Ok(()));
    assert_eq!(race.locks(), (1, 1));
}

#[test]
fn tfa_7_nine_correct_answers_and_one_wrong_answer_in_parallel_start_no_lock() {
    let race = Race::new();
    let ten = race.challenges(10);
    let mut bodies = [CORRECT; 10];
    bodies[9] = WRONG;
    race.held.released.store(false, Ordering::SeqCst);
    race.with_answers(&ten, &bodies, |requests| {
        for n in 0..10 {
            assert!(!requests.step(n));
        }
        race.held.released.store(true, Ordering::SeqCst);
        // The wrong answer is the tenth examined answer, and it completes first.
        requests.finish(9);
        requests.run(&mut |_| 0);
        assert_eq!(requests.count(Ok(())), 9);
        assert_eq!(requests.count(Err(ErrorCode::InvalidCredentials)), 1);
    });
    assert_eq!(race.locks(), (0, 0));
}

#[test]
fn tfa_7_ten_wrong_answers_and_a_refused_request_in_parallel_start_the_lock() {
    let race = Race::new();
    let eleven = race.challenges(11);
    race.held.released.store(false, Ordering::SeqCst);
    race.with_answers(&eleven, &[WRONG; 11], |requests| {
        for n in 0..10 {
            assert!(!requests.step(n));
        }
        // The server refuses the eleventh answer while it examines the other ten.
        assert!(requests.step(10));
        assert_eq!(requests.count(Err(ErrorCode::RateLimited)), 1);
        assert_eq!(race.locks(), (0, 0));
        race.held.released.store(true, Ordering::SeqCst);
        requests.run(&mut |_| 0);
        assert_eq!(requests.count(Err(ErrorCode::InvalidCredentials)), 10);
    });
    assert_eq!(race.held.examined(), 10);
    assert_eq!(race.locks(), (1, 1));
}
