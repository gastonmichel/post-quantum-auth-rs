//! The kernel contracts between features (ARC-5).
//!
//! Features never call each other. A feature registers a contract, and the
//! kernel calls it. The sign-in result and the sessions come in later work.
//! Thus some types in this module are placeholders with only the fields that
//! the spec gives at this time.

use std::sync::Arc;

use pqauth_types::{ChallengeId, SessionId, UserId};

use crate::context::Cx;
use crate::error::AuthError;
use crate::feature::RawInput;
use crate::ports::{BoxFuture, MaybeSend, MaybeSync};

/// A check that runs after a first factor was successful (ARC-5).
pub trait SignInGate: MaybeSend + MaybeSync {
    /// Permits the sign-in, refuses it, or asks for one more challenge.
    fn check<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        attempt: &'a Authenticated,
    ) -> BoxFuture<'a, Result<GateDecision, AuthError>>;
}

/// The decision of a [`SignInGate`].
#[derive(Debug)]
#[non_exhaustive]
pub enum GateDecision {
    /// The gate permits the sign-in.
    Permit,
    /// The gate refuses the sign-in with this error.
    Refuse(AuthError),
    /// The user must answer one more challenge with one of these factors.
    Challenge(Vec<FactorKind>),
}

/// A verifier for the answer to a pending challenge (ARC-5).
pub trait FactorVerifier: MaybeSend + MaybeSync {
    /// Gives the kind of factor that this verifier examines.
    fn kind(&self) -> FactorKind;

    /// Verifies the answer to the challenge.
    fn verify<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        challenge: ChallengeId,
        answer: RawInput<'a>,
    ) -> BoxFuture<'a, Result<(), AuthError>>;
}

/// A resolver for a credential that is not a session, for example an API key (ARC-5).
pub trait CredentialResolver: MaybeSend + MaybeSync {
    /// Gives the principal of `credential`, or `None` if this resolver does not know the credential.
    fn resolve<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        credential: &'a str,
    ) -> BoxFuture<'a, Result<Option<Principal>, AuthError>>;
}

/// An enricher that attaches the context of a feature to a resolved session (ARC-5).
pub trait SessionEnricher: MaybeSend + MaybeSync {
    /// Attaches the context of the feature to the session.
    fn enrich<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        session: SessionId,
    ) -> BoxFuture<'a, Result<(), AuthError>>;
}

/// A listener for kernel events (ARC-5).
pub trait Listener: MaybeSend + MaybeSync {
    /// Receives one kernel event.
    fn on<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        event: &'a KernelEvent,
    ) -> BoxFuture<'a, Result<(), AuthError>>;
}

/// A user who passed a first factor. This type is a placeholder (ARC-5).
///
/// The sessions work adds the method and the strength.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Authenticated {
    /// The user.
    pub user_id: UserId,
}

impl Authenticated {
    /// Makes the value for `user_id`.
    #[must_use]
    pub fn new(user_id: UserId) -> Self {
        Self { user_id }
    }
}

/// The principal of a credential that is not a session. This type is a placeholder (ARC-5).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Principal {
    /// The user of the credential.
    pub user_id: UserId,
}

impl Principal {
    /// Makes the value for `user_id`.
    #[must_use]
    pub fn new(user_id: UserId) -> Self {
        Self { user_id }
    }
}

/// A kind of factor that answers a challenge (ARC-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FactorKind {
    /// A TOTP code.
    Totp,
    /// A recovery code.
    RecoveryCode,
    /// A one-time code sent by email.
    EmailCode,
    /// A passkey.
    Passkey,
}

/// A kernel event that a [`Listener`] receives (ARC-5).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum KernelEvent {
    /// A user was created.
    UserCreated(UserId),
    /// A user was deleted.
    UserDeleted(UserId),
    /// A deleted user was restored.
    UserRestored(UserId),
    /// A deleted user was purged.
    UserPurged(UserId),
    /// A user verified the email address.
    EmailVerified(UserId),
    /// A session was revoked.
    SessionRevoked(SessionId),
    /// The password of a user changed.
    PasswordChanged(UserId),
}

/// The contracts that the features register (ARC-5).
#[derive(Default)]
pub struct Contracts {
    sign_in_gates: Vec<Arc<dyn SignInGate>>,
    factor_verifiers: Vec<Arc<dyn FactorVerifier>>,
    credential_resolvers: Vec<Arc<dyn CredentialResolver>>,
    session_enrichers: Vec<Arc<dyn SessionEnricher>>,
    listeners: Vec<Arc<dyn Listener>>,
}

impl Contracts {
    /// Registers a sign-in gate.
    pub fn sign_in_gate(&mut self, gate: Arc<dyn SignInGate>) {
        self.sign_in_gates.push(gate);
    }

    /// Registers a factor verifier.
    pub fn factor_verifier(&mut self, verifier: Arc<dyn FactorVerifier>) {
        self.factor_verifiers.push(verifier);
    }

    /// Registers a credential resolver.
    pub fn credential_resolver(&mut self, resolver: Arc<dyn CredentialResolver>) {
        self.credential_resolvers.push(resolver);
    }

    /// Registers a session enricher.
    pub fn session_enricher(&mut self, enricher: Arc<dyn SessionEnricher>) {
        self.session_enrichers.push(enricher);
    }

    /// Registers a listener.
    pub fn listener(&mut self, listener: Arc<dyn Listener>) {
        self.listeners.push(listener);
    }

    /// Gives the sign-in gates, in the sequence of registration.
    #[must_use]
    pub fn sign_in_gates(&self) -> &[Arc<dyn SignInGate>] {
        &self.sign_in_gates
    }

    /// Gives the factor verifiers, in the sequence of registration.
    #[must_use]
    pub fn factor_verifiers(&self) -> &[Arc<dyn FactorVerifier>] {
        &self.factor_verifiers
    }

    /// Gives the credential resolvers, in the sequence of registration.
    #[must_use]
    pub fn credential_resolvers(&self) -> &[Arc<dyn CredentialResolver>] {
        &self.credential_resolvers
    }

    /// Gives the session enrichers, in the sequence of registration.
    #[must_use]
    pub fn session_enrichers(&self) -> &[Arc<dyn SessionEnricher>] {
        &self.session_enrichers
    }

    /// Gives the listeners, in the sequence of registration.
    #[must_use]
    pub fn listeners(&self) -> &[Arc<dyn Listener>] {
        &self.listeners
    }
}
