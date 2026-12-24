//! A fake passkeys feature for the tests of the passkey as a second factor (PKY-12).
//!
//! It gives only the verifier of the method `passkey`, as the passkeys feature does (ARC-5).
//! The test selects the users who have a passkey. An answer with the credential `present`
//! is correct with no user verification, and the credential `verified` is correct with it.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError};

use pqauth_core::contracts::{Contracts, FactorKind, FactorProof, FactorVerifier};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::operation::OperationId;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::session::Strength;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_types::{ChallengeId, UserId};

/// A hook that runs one time after a call of `available`.
type AfterAvailable = Box<dyn FnOnce() + Send>;

/// The fake feature. A clone shares the users with a passkey and the hook.
#[derive(Clone, Default)]
pub struct FakePasskeys {
    users: Arc<Mutex<BTreeSet<UserId>>>,
    /// The users with a passkey that the server cannot verify: a classical passkey after the
    /// application removed the verifier (PKY-14).
    unverifiable: Arc<Mutex<BTreeSet<UserId>>>,
    after_available: Arc<Mutex<Option<AfterAvailable>>>,
}

impl FakePasskeys {
    /// Gives `user` a passkey.
    pub fn add(&self, user: UserId) {
        self.lock().insert(user);
    }

    /// Makes the passkey of `user` a passkey that the server cannot verify (PKY-14).
    pub fn unverifiable(&self, user: UserId) {
        self.lock().remove(&user);
        self.unverifiable
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(user);
    }

    /// Deletes the passkey of `user`.
    pub fn remove(&self, user: UserId) {
        self.lock().remove(&user);
    }

    /// Runs `hook` one time after the next call of `available`. A test uses it to change the
    /// rows between the read of the passkey and the write of a route.
    pub fn after_available(&self, hook: impl FnOnce() + Send + 'static) {
        *self
            .after_available
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Box::new(hook));
    }

    fn has(&self, user: UserId) -> bool {
        self.lock().contains(&user)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeSet<UserId>> {
        self.users.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The verifier of the method `passkey`.
struct Verifier(FakePasskeys);

impl FactorVerifier for Verifier {
    fn kind(&self) -> FactorKind {
        FactorKind::Passkey
    }

    fn verify<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: UserId,
        challenge: Option<ChallengeId>,
        answer: RawInput<'a>,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async move {
            self.verify_answer(cx, user, challenge, answer)
                .await
                .map(|_| ())
        })
    }

    fn verify_answer<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        user: UserId,
        _challenge: Option<ChallengeId>,
        answer: RawInput<'a>,
    ) -> BoxFuture<'a, Result<FactorProof, AuthError>> {
        let body: serde_json::Value = serde_json::from_slice(answer.body).unwrap_or_default();
        let has = self.0.has(user);
        Box::pin(async move {
            match body["credential"].as_str() {
                Some("present") if has => Ok(FactorProof::new(Strength::PostQuantum, false)),
                Some("verified") if has => Ok(FactorProof::new(Strength::PostQuantum, true)),
                _ => Err(AuthError::new(ErrorCode::InvalidCredentials)),
            }
        })
    }

    fn available<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        let has = self.0.has(user);
        let hook = self
            .0
            .after_available
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(hook) = hook {
            hook();
        }
        Box::pin(async move { Ok(has) })
    }

    fn enrolled<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        let stored = self
            .0
            .unverifiable
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&user);
        let has = self.0.has(user) || stored;
        Box::pin(async move { Ok(has) })
    }
}

impl Feature for FakePasskeys {
    fn id(&self) -> FeatureId {
        FeatureId::Passkeys
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.factor_verifier(Arc::new(Verifier(self.clone())));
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
