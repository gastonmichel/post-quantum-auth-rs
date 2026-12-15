//! The test world of the kernel scenarios: an `Auth` value with the fake ports and the store in memory.
#![allow(dead_code, unreachable_pub, clippy::unused_self)]

use core::time::Duration;
use std::sync::Arc;

use pqauth_core::ErrorCode;
use pqauth_core::contracts::{
    Authenticated, Contracts, FactorKind, FactorVerifier, GateDecision, KernelEvent, Listener,
    SignInGate,
};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::operation::IssuedSession;
use pqauth_core::operation::OperationId;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::session::{AuthMethod, Strength};
use pqauth_core::sign_in::{SignInOutcome, complete_sign_in};
use pqauth_core::user::User;
use pqauth_core::{Auth, AuthBuilder, AuthError, BaseUrl, Caller, Cx, WithStore};
use pqauth_testkit::{MemoryStore, TestPorts, fixtures, now_or_never};
use pqauth_types::ChallengeId;
use pqauth_types::{Email, Secret, Timestamp, UserId};

/// The fake ports of one test and the `Auth` value that uses them.
pub struct World {
    pub ports: TestPorts,
    pub auth: Auth,
}

impl World {
    pub fn new() -> Self {
        Self::with(|builder| builder)
    }

    pub fn with(
        configure: impl FnOnce(
            AuthBuilder<BaseUrl, WithStore<MemoryStore>>,
        ) -> AuthBuilder<BaseUrl, WithStore<MemoryStore>>,
    ) -> Self {
        Self::with_ports(TestPorts::new(), configure)
    }

    /// Makes a world with the fake ports `ports`. Two worlds with the same ports act as two instances.
    pub fn with_ports(
        ports: TestPorts,
        configure: impl FnOnce(
            AuthBuilder<BaseUrl, WithStore<MemoryStore>>,
        ) -> AuthBuilder<BaseUrl, WithStore<MemoryStore>>,
    ) -> Self {
        let auth = configure(pqauth_testkit::builder(&ports).unwrap())
            .build()
            .unwrap();
        Self { ports, auth }
    }

    /// Writes the user `n` with a verified address, and gives its identifier.
    pub fn user(&self, n: u8) -> UserId {
        let id = fixtures::user_id(n);
        self.ports.store.insert_user(User {
            id,
            email: Some(Email::new(format!("user{n}@example.com"))),
            email_verified_at: Some(self.now()),
            name: Some(format!("User {n}")),
        });
        id
    }

    pub fn now(&self) -> Timestamp {
        let micros = i64::try_from(self.ports.clock_now().as_micros()).unwrap();
        Timestamp::from_unix_micros(micros).unwrap()
    }

    pub fn now_plus(&self, by: Duration) -> Timestamp {
        let by = i64::try_from(by.as_micros()).unwrap();
        Timestamp::from_unix_micros(self.now().unix_micros() + by).unwrap()
    }

    pub fn advance(&self, by: Duration) {
        self.ports.clock.advance(by);
    }

    /// Makes a context with no session for `caller`.
    pub fn cx(&self, caller: Caller) -> Cx<'_> {
        Cx::new(&self.auth, caller)
    }

    /// Makes a context for the session token `token`, with the session that the kernel resolves.
    pub fn cx_with_token(&self, token: &str) -> Cx<'_> {
        self.resolve(caller_with_token(token)).unwrap()
    }

    pub fn resolve(&self, caller: Caller) -> Result<Cx<'_>, AuthError> {
        now_or_never(Cx::resolve(&self.auth, caller)).unwrap()
    }

    /// Signs the user in with an email link: this method marks the browser as known (SES-11).
    pub fn sign_in(&self, user: UserId) -> IssuedSession {
        let attempt = Authenticated::new(user).method(AuthMethod::EmailLink, Strength::Symmetric);
        match self.complete(&self.cx(Caller::default()), attempt) {
            Ok(SignInOutcome::Complete(issued)) => issued,
            _ => panic!("the sign-in did not complete"),
        }
    }

    pub fn complete(
        &self,
        cx: &Cx<'_>,
        attempt: Authenticated,
    ) -> Result<SignInOutcome, AuthError> {
        now_or_never(complete_sign_in(cx, attempt)).unwrap()
    }
}

/// A caller that sends `token` as its session credential.
pub fn caller_with_token(token: &str) -> Caller {
    Caller {
        credential: Some(Secret::new(token.to_owned())),
        ..Caller::default()
    }
}

/// Gives the time of the fake clock of `ports`.
trait ClockNow {
    fn clock_now(&self) -> Duration;
}

impl ClockNow for TestPorts {
    fn clock_now(&self) -> Duration {
        use pqauth_core::ports::Clock;
        self.clock.now()
    }
}

/// The TOTP code that the fake verifier accepts.
pub const GOOD_CODE: &[u8] = b"123456";

/// A fake two-factor feature: its gate asks for a TOTP code, and its verifier accepts [`GOOD_CODE`].
pub struct TwoFactor;

struct AskTotp;

impl SignInGate for AskTotp {
    fn check<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _attempt: &'a Authenticated,
    ) -> BoxFuture<'a, Result<GateDecision, AuthError>> {
        Box::pin(async { Ok(GateDecision::Challenge(vec![FactorKind::Totp])) })
    }
}

struct TotpVerifier;

impl FactorVerifier for TotpVerifier {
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
        let correct = answer.body == GOOD_CODE;
        Box::pin(async move {
            if correct {
                Ok(())
            } else {
                Err(AuthError::new(ErrorCode::InvalidCredentials))
            }
        })
    }
}

impl Feature for TwoFactor {
    fn id(&self) -> FeatureId {
        FeatureId::TwoFactor
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.sign_in_gate(Arc::new(AskTotp));
        reg.factor_verifier(Arc::new(TotpVerifier));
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

/// A fake feature with an email code as the second factor: its gate asks for
/// an email code, and its verifier accepts [`GOOD_CODE`].
pub struct EmailCodeFactor;

struct AskEmailCode;

impl SignInGate for AskEmailCode {
    fn check<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _attempt: &'a Authenticated,
    ) -> BoxFuture<'a, Result<GateDecision, AuthError>> {
        Box::pin(async { Ok(GateDecision::Challenge(vec![FactorKind::EmailCode])) })
    }
}

struct EmailCodeVerifier;

impl FactorVerifier for EmailCodeVerifier {
    fn kind(&self) -> FactorKind {
        FactorKind::EmailCode
    }

    fn verify<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: UserId,
        challenge: Option<ChallengeId>,
        answer: RawInput<'a>,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        TotpVerifier.verify(cx, user, challenge, answer)
    }
}

impl Feature for EmailCodeFactor {
    fn id(&self) -> FeatureId {
        FeatureId::Passwordless
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.sign_in_gate(Arc::new(AskEmailCode));
        reg.factor_verifier(Arc::new(EmailCodeVerifier));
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

/// A gate that refuses each sign-in with `permission_denied`.
pub struct Refuse;

impl SignInGate for Refuse {
    fn check<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _attempt: &'a Authenticated,
    ) -> BoxFuture<'a, Result<GateDecision, AuthError>> {
        Box::pin(async {
            Ok(GateDecision::Refuse(AuthError::new(
                ErrorCode::PermissionDenied,
            )))
        })
    }
}

/// A feature that registers the [`Refuse`] gate.
pub struct Banned;

impl Feature for Banned {
    fn id(&self) -> FeatureId {
        FeatureId::Admin
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.sign_in_gate(Arc::new(Refuse));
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

/// A caller that sends `binding` as the binding secret of a challenge (API-7).
pub fn caller_with_binding(binding: &str) -> Caller {
    Caller {
        challenge_binding: Some(Secret::new(binding.to_owned())),
        ..Caller::default()
    }
}

/// Signs the user in with an email link in a world with [`TwoFactor`], and gives the challenge and its binding.
pub fn pending_challenge(world: &World, user: UserId) -> (ChallengeId, String, Timestamp) {
    let attempt = Authenticated::new(user).method(AuthMethod::EmailLink, Strength::Symmetric);
    match world.complete(&world.cx(Caller::default()), attempt) {
        Ok(SignInOutcome::ChallengeRequired {
            challenge,
            binding,
            expires_at,
            ..
        }) => (challenge, binding.expose_secret().to_owned(), expires_at),
        _ => panic!("the sign-in did not ask for a challenge"),
    }
}

impl World {
    /// Signs the user in with an email link and the TOTP code, in a world with [`TwoFactor`]. Gives the session token.
    pub fn signed_in_with_factor(&self, user: UserId) -> String {
        use pqauth_core::operation::SessionEffect;
        use pqauth_core::sign_in::{VerifyChallengeInput, verify_challenge};

        let (id, binding, _) = pending_challenge(self, user);
        let cx = self.cx(caller_with_binding(&binding));
        let input = VerifyChallengeInput {
            method: FactorKind::Totp,
            token: None,
            trust_device: false,
        };
        let reply = now_or_never(verify_challenge(
            &cx,
            id,
            &input,
            RawInput { body: GOOD_CODE },
        ))
        .unwrap()
        .unwrap();
        let SessionEffect::Issue(issued) = reply.effects.session else {
            panic!("the reply does not issue the session");
        };
        issued.token.expose_secret().to_owned()
    }
}

/// A listener that keeps each kernel event.
#[derive(Default)]
pub struct EventLog(std::sync::Mutex<Vec<KernelEvent>>);

impl EventLog {
    pub fn events(&self) -> Vec<KernelEvent> {
        self.0.lock().unwrap().clone()
    }
}

impl Listener for EventLog {
    fn on<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        event: &'a KernelEvent,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        self.0.lock().unwrap().push(event.clone());
        Box::pin(async { Ok(()) })
    }
}

/// A feature that registers an [`EventLog`] as a listener.
pub struct Listening(pub Arc<EventLog>);

impl Feature for Listening {
    fn id(&self) -> FeatureId {
        FeatureId::Credentials
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.listener(self.0.clone());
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
