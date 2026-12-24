//! The kernel contracts between features (ARC-5).
//!
//! Features never call each other. A feature registers a contract, and the
//! kernel calls it. The sign-in result and the sessions come in later work.
//! Thus some types in this module are placeholders with only the fields that
//! the spec gives at this time.

use std::sync::Arc;

use pqauth_crypto::token::SecretToken;
use pqauth_types::{
    ChallengeId, Email, IdentityId, OrganizationId, PrincipalKind, Secret, SessionId, Timestamp,
    UserId,
};

pub use crate::bearer::{
    API_KEY_PREFIX, ActiveKeys, Bearer, KeyAction, KeyOwner, KeyOwnerPolicy, active_key_count,
};
use crate::challenge::Challenge;
use crate::context::Cx;
use crate::deletion::CountedPlan;
use crate::describe::{Describe, Schema};
use crate::error::{AuthError, ErrorCode};
use crate::feature::{FeatureId, RawInput};
use crate::keys::SigningKeyInfo;
use crate::mail::OutboundEmail;
use crate::ports::{BoxFuture, MaybeSend, MaybeSync};
use crate::session::{AuthMethod, Strength};
use crate::store::{Committed, TokenDigest};
use crate::user::User;
use crate::users::{SignUpMode, SignUpSource};
use serde::{Deserialize, Serialize};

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
    /// The confirmation link of this sign-in is the second factor (TFA-6).
    ///
    /// A gate gives this decision only when [`Authenticated::confirmed_by_link`] is `true`. Else
    /// the kernel refuses the sign-in with an internal error. If no gate asks for a challenge,
    /// the session has the method `email_link` after the first method.
    ConfirmedByLink,
}

/// The state of an account that an administrator disabled (ADM-2). The reason is not here,
/// because the user must not see it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Disabled {
    /// The time at which the account operates again, or `None` with no end time.
    pub until: Option<Timestamp>,
}

/// The value "the account of the user is disabled" that a feature gives to the kernel
/// (ARC-5, ADM-2).
///
/// The kernel reads the value through [`check_account`] after it wrote a session, and before
/// a step-up and a handoff. Thus a sign-in at the same time as the ban leaves no session. A
/// feature with a different credential, for example an API key, also calls the function.
pub trait AccountStatus: MaybeSend + MaybeSync {
    /// Gives the state of the account of `user` if it is disabled at this time.
    ///
    /// An error refuses the operation.
    fn disabled<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<Option<Disabled>, AuthError>>;
}

/// A verifier for the answer to a pending challenge (ARC-5).
pub trait FactorVerifier: MaybeSend + MaybeSync {
    /// Gives the kind of factor that this verifier examines.
    fn kind(&self) -> FactorKind;

    /// Verifies the answer of `user`: the answer to the pending challenge
    /// `challenge`, or a step-up when `challenge` is `None` (SES-5).
    fn verify<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: UserId,
        challenge: Option<ChallengeId>,
        answer: RawInput<'a>,
    ) -> BoxFuture<'a, Result<(), AuthError>>;

    /// Verifies the answer as [`verify`](Self::verify), and gives the proof of the answer
    /// (PKY-12). The kernel calls this function.
    ///
    /// The default calls [`verify`](Self::verify) and gives [`FactorProof::default`]: a
    /// symmetric factor with no user verification. A verifier with a different proof, for example
    /// a passkey, implements this function.
    fn verify_answer<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: UserId,
        challenge: Option<ChallengeId>,
        answer: RawInput<'a>,
    ) -> BoxFuture<'a, Result<FactorProof, AuthError>> {
        Box::pin(async move {
            self.verify(cx, user, challenge, answer).await?;
            Ok(FactorProof::default())
        })
    }

    /// Gives `true` if `user` can answer with this verifier at this time (SES-5). The default
    /// is `true`.
    ///
    /// The kernel uses the value only for the list of the step-up methods. It asks for the
    /// value of an email code only for a user with no second factor, and only in a session with
    /// a password or a provider (TFA-6). It asks for the value of each other verifier only for
    /// a user who has a second factor.
    fn available<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async { Ok(true) })
    }

    /// Gives `true` if `user` has this factor, also if the server cannot verify it at this time
    /// (PKY-14). An example is a classical passkey after the application removed the verifier.
    /// The default is the value of [`FactorVerifier::available`].
    ///
    /// A feature uses the value for "the user has a second factor". Thus a change of the
    /// configuration does not remove a second factor.
    fn enrolled<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        self.available(cx, user)
    }
}

/// The proof of a correct answer that a [`FactorVerifier`] gives to the kernel (PKY-12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct FactorProof {
    /// The strength of the factor (SES-4). The session keeps it with the method.
    pub strength: Strength,
    /// `true` if the authenticator verified the user for a passkey answer (PKY-12). Set `true`
    /// only if the flag UV of the signed authenticator data is set.
    pub user_verified: bool,
}

impl FactorProof {
    /// Makes the proof of an answer with `strength` and the user verification `user_verified`.
    #[must_use]
    pub const fn new(strength: Strength, user_verified: bool) -> Self {
        Self {
            strength,
            user_verified,
        }
    }
}

impl Default for FactorProof {
    /// A symmetric factor with no user verification, for example a TOTP code.
    fn default() -> Self {
        Self::new(Strength::Symmetric, false)
    }
}

/// The check of a password for a step-up (SES-5, ARC-7).
///
/// The feature that holds the passwords registers this contract. It is not a
/// [`FactorVerifier`], and [`FactorKind`] has no password. Thus a password can never be an
/// answer to a second-factor challenge, and a gate can never ask for it.
pub trait PasswordVerifier: MaybeSend + MaybeSync {
    /// Verifies `password` of `user`, who has a session.
    ///
    /// The feature counts the request and each wrong password on the limits and on the lock
    /// of a password sign-in (ARC-7). An account with no password and a password that waits
    /// for a reset (SES-11) give the error of a wrong password, in the same time.
    fn verify_password<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: &'a User,
        password: &'a Secret<String>,
    ) -> BoxFuture<'a, Result<(), AuthError>>;
}

/// A resolver for a credential that is not a session, for example an API key (ARC-5).
pub trait CredentialResolver: MaybeSend + MaybeSync {
    /// Gives the bearer of `credential`, or `None` if this resolver does not know the credential.
    ///
    /// An error refuses the request, for example `rate_limited` or `unavailable`. With `None`
    /// from each resolver, the request is anonymous.
    fn resolve<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        credential: &'a str,
    ) -> BoxFuture<'a, Result<Option<Bearer>, AuthError>>;
}

/// The context that the features attach to a resolved session (ARC-5).
///
/// No permission check uses a value of this context (ORG-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct SessionContext {
    /// The organization that the user prefers in this session (ORG-2). The organizations
    /// feature gives it only while the user is a member.
    pub preferred_organization: Option<OrganizationId>,
}

/// An enricher that attaches the context of a feature to a resolved session (ARC-5).
///
/// The kernel calls it each time that it finds the session of a request. An error refuses the
/// request.
pub trait SessionEnricher: MaybeSend + MaybeSync {
    /// Attaches the context of the feature to the session `session`.
    ///
    /// `cx` does not have the session at this time.
    fn enrich<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        session: SessionId,
        context: &'a mut SessionContext,
    ) -> BoxFuture<'a, Result<(), AuthError>>;
}

/// A lock for the first factors of a user, after the user denies a sign-in (ARC-5, SES-11).
///
/// The credentials feature and each feature that holds a first factor
/// register this contract. The kernel calls it before it sends the reset
/// link. If it fails, the deny fails, and the client can send it again.
/// A deny of a sign-in through a provider calls [`IdentityUnlink`] in place of this contract.
pub trait CredentialLock: MaybeSend + MaybeSync {
    /// Makes the first factors of `user` that this feature holds unusable until a reset.
    fn lock<'a>(&'a self, cx: &'a Cx<'a>, user: UserId) -> BoxFuture<'a, Result<(), AuthError>>;
}

/// The unlink of one identity at a provider, after the user denies a sign-in through this
/// provider (ARC-5, SES-12).
///
/// The feature that holds the identities registers this contract. The kernel calls it in place
/// of each [`CredentialLock`]. If it fails, the deny fails, and the client can send it again.
pub trait IdentityUnlink: MaybeSend + MaybeSync {
    /// Unlinks `identity` from `user`, also if it is the last sign-in method of the user, and
    /// sends the notice of the change.
    ///
    /// If the identity is gone or belongs to a different user, the function changes nothing,
    /// sends nothing and gives no error. Thus the kernel can call it again.
    fn unlink<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: UserId,
        identity: IdentityId,
    ) -> BoxFuture<'a, Result<(), AuthError>>;
}

/// The deletion of the passkeys that a user added during a denied sign-in (ARC-5, PKY-11).
///
/// The feature that holds the passkeys registers this contract. The kernel calls it when the
/// user denies a sign-in that completed, for each method of the sign-in. The call comes after
/// the credential locks and the mark of the sign-ins, and before the deletion of the known
/// devices and of the sessions. If it fails, the deny fails, and the client can send it again.
pub trait PasskeyRevocation: MaybeSend + MaybeSync {
    /// In one batch of the store, ends at `now` the open sign-ins and registrations of `user`,
    /// deletes each passkey of `user` that the user added at or after `since`, also the last
    /// sign-in method, and deletes all sessions of `user`. With separate steps, a person with a
    /// session can register a passkey between two steps.
    ///
    /// Each deleted passkey emits its event and sends its notice. Gives the deleted sessions, and
    /// the kernel emits `SessionRevoked` for each one. The error of a row that the store cannot
    /// read is in the [`Committed`] value, and the batch stays committed (STO-3). A repeat
    /// deletes nothing. Thus the kernel can call it again.
    fn delete_added_since<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: UserId,
        since: Timestamp,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Committed<Vec<SessionId>>, AuthError>>;
}

/// The value "the user has a second factor" that a feature gives to the kernel (TFA-8).
///
/// The organizations feature and the admin feature use this value through
/// [`has_second_factor`] to enforce a rule.
pub trait SecondFactorStatus: MaybeSend + MaybeSync {
    /// Gives `true` if `user` has an active second factor of this feature.
    fn has_second_factor<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>>;

    /// Gives `true` if `user` turned on the passkey as a second factor in this feature (PKY-12),
    /// also while the user has no passkey. The default is `false`.
    ///
    /// The passkeys feature uses the value through [`has_passkey_choice`]. Under a rule of TFA-8,
    /// the user cannot delete the last ML-DSA passkey while the choice is on.
    fn has_passkey_choice<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async { Ok(false) })
    }
}

/// The rule "this user can never skip the second factor on a known device" (TFA-5, TFA-8).
///
/// A feature with such a rule registers this contract, for example for the users with a
/// global admin role. For a user under the rule, the kernel does not give the option, and
/// each skip that is on the devices of the user has no effect.
pub trait SecondFactorSkipPolicy: MaybeSend + MaybeSync {
    /// Gives `true` if `user` can never skip the second factor.
    fn never_skips<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>>;
}

/// The rule "a second factor is necessary" for one user (TFA-8).
///
/// The sequence of the values is from the weakest to the strictest. If more than one feature
/// gives a rule, the strictest value applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum SecondFactorRule {
    /// A second factor is not necessary.
    #[default]
    NotNecessary,
    /// A second factor is necessary. An email code and a confirmation link satisfy the rule,
    /// as TFA-6 permits.
    Necessary,
    /// A second factor that is not the mailbox is necessary.
    NecessaryNotMailbox,
}

/// The value "a second factor is necessary" that a feature gives to the kernel (TFA-8).
///
/// The kernel examines the rule before it issues a session. A user who does not satisfy the
/// rule must enroll TOTP: the one method of the challenge is
/// [`FactorKind::TotpEnrollment`]. Each feature reads the rule through
/// [`second_factor_rule`].
pub trait SecondFactorRequirement: MaybeSend + MaybeSync {
    /// Gives the rule of this feature for `user`.
    ///
    /// An error refuses the sign-in.
    fn rule<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<SecondFactorRule, AuthError>>;
}

/// The removal of the second factors of a user by the application (TFA-4).
///
/// Each feature that holds a second factor registers this contract. The function
/// `auth.users().remove_factors(user_id)` calls it.
pub trait SecondFactorRemoval: MaybeSend + MaybeSync {
    /// Removes each second factor of `user` that this feature holds, in one batch.
    ///
    /// The batch also ends the pending second-factor sign-ins and the skips of the user
    /// (TFA-5). After the batch, the feature sends the notice `SecondFactorChanged`. Gives
    /// `false` if the user had no active factor of this feature.
    fn remove_factors<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: &'a User,
    ) -> BoxFuture<'a, Result<bool, AuthError>>;

    /// Does the work of [`remove_factors`](Self::remove_factors), and gives the result of the commit
    /// also if a row is not readable (STO-3). The notice then also goes to the user. An error means
    /// that the store did not confirm a commit. [`Committed`] gives the full rule.
    ///
    /// The default is correct for a feature whose store reads the rows before its commit. The
    /// kernel calls this function.
    fn remove_factors_committed<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: &'a User,
    ) -> BoxFuture<'a, Result<Committed<bool>, AuthError>> {
        Box::pin(async move { self.remove_factors(cx, user).await.map(Committed::readable) })
    }
}

crate::described! {
    /// A provider of the configuration in a response. It never has a secret or a subject.
    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
    pub struct ProviderView {
        /// The identifier of the provider, as in the path of its routes.
        pub id: String,
        /// The name of the provider for a person.
        pub name: String,
    }
}

/// The value "the user has a first factor of this feature" that a feature gives to the kernel (OAC-5).
///
/// A feature asks for this value through [`has_first_factor_outside`] before it removes a
/// sign-in method. Thus it never removes the last one.
pub trait FirstFactorStatus: MaybeSend + MaybeSync {
    /// Gives the feature that holds the first factor.
    fn feature(&self) -> FeatureId;

    /// Gives `true` if `user` can sign in with a first factor of this feature at this time.
    fn has_first_factor<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>>;

    /// Gives the providers of this feature that `user` linked, each one time (OAC-5).
    ///
    /// The kernel shows them to the user: `GET /v1/user/sign-in-methods`. The default is no
    /// provider.
    fn linked_providers<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<Vec<ProviderView>, AuthError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    /// Gives the step-up method of this feature if the account of `user` has it (SES-5).
    ///
    /// The default is `None`: the feature has no step-up method.
    fn step_up<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<Option<StepUpOffer>, AuthError>> {
        Box::pin(async { Ok(None) })
    }

    /// Gives the count of the passkeys of `user` that can sign in (PKY-10, PKY-11).
    ///
    /// The kernel shows it in `GET /v1/user/sign-in-methods` and in the message
    /// `PasswordChanged`. The default is `None`: the feature has no passkeys.
    fn passkey_count<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<Option<u64>, AuthError>> {
        Box::pin(async { Ok(None) })
    }
}

/// A method that completes a step-up (SES-5). The sequence is the sequence of the list in
/// the `reauthentication_required` problem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum StepUpMethod {
    /// The password of the user.
    Password,
    /// A passkey (PKY-12).
    Passkey,
    /// A TOTP code.
    Totp,
    /// A recovery code.
    RecoveryCode,
    /// A code to the verified address of the user, as a second factor (TFA-6).
    EmailCode,
    /// A link to the verified address of the user.
    EmailLink,
    /// A round trip to a provider that the user linked before.
    Provider,
}

impl StepUpMethod {
    /// Gives the stable name of the method.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Passkey => "passkey",
            Self::Totp => "totp",
            Self::RecoveryCode => "recovery_code",
            Self::EmailCode => "email_code",
            Self::EmailLink => "email_link",
            Self::Provider => "provider",
        }
    }
}

/// The step-up method that an account has from one feature (SES-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepUpOffer {
    /// The method.
    pub method: StepUpMethod,
    /// `false` if the account has the method, but the user cannot use it at this time. An
    /// example is a password that waits for a reset (SES-11). Such a password is not in the
    /// list, and it still stops the two weak methods.
    pub usable: bool,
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

/// A count of the rows of a feature that use a root key version (ARC-5, CRY-3).
///
/// Each feature that stores a value under a root key version registers this
/// contract. Examples are a sealed blob and a keyed MAC. The command
/// `auth keys status` adds the counts of all features.
pub trait KeyUse: MaybeSend + MaybeSync {
    /// Gives the count of rows of this feature that use the root key `version`.
    fn count<'a>(&'a self, cx: &'a Cx<'a>, version: u32) -> BoxFuture<'a, Result<u64, AuthError>>;
}

/// A user who passed a first factor (ARC-5).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
// Each flag is an independent fact of the sign-in.
#[allow(clippy::struct_excessive_bools)]
pub struct Authenticated {
    /// The user.
    pub user_id: UserId,
    /// The method of the first factor (SES-4).
    pub method: AuthMethod,
    /// The strength of the method (SES-4).
    pub strength: Strength,
    /// `false` for "do not remember me" (SES-2).
    pub persistent: bool,
    /// `true` if this sign-in through a provider created the account (SES-12). The default is
    /// `false`.
    pub new_account: bool,
    /// `true` if the answer of the provider came in a cross-site form, which has no
    /// known-device cookie (SES-12). The default is `false`.
    pub cross_site: bool,
    /// The identity at the provider that the sign-in used (SES-12). The default is `None`. A
    /// deny of the sign-in unlinks it.
    pub identity: Option<IdentityId>,
    /// `true` if the confirmation link of this sign-in proved control of the mailbox of the user
    /// in this browser (SES-10, TFA-6). The default is `false`.
    ///
    /// Only the kernel sets it, for a gate. The kernel does not use the value of a feature.
    pub confirmed_by_link: bool,
    /// `true` if the authenticator verified the user for this passkey sign-in (PKY-10). The
    /// default is `false`. The kernel uses it only for the method `passkey` with the strength
    /// `post_quantum`. Then the session gets assurance 2, and no gate asks for a second factor.
    pub user_verified: bool,
}

impl Authenticated {
    /// Makes the value for a password sign-in of `user_id`, with persistence.
    #[must_use]
    pub fn new(user_id: UserId) -> Self {
        Self {
            user_id,
            method: AuthMethod::Password,
            strength: Strength::Symmetric,
            persistent: true,
            new_account: false,
            cross_site: false,
            identity: None,
            confirmed_by_link: false,
            user_verified: false,
        }
    }

    /// Sets the method of the first factor and its strength.
    #[must_use]
    pub fn method(mut self, method: AuthMethod, strength: Strength) -> Self {
        self.method = method;
        self.strength = strength;
        self
    }

    /// Sets the persistence of the session (SES-2).
    #[must_use]
    pub fn persistent(mut self, persistent: bool) -> Self {
        self.persistent = persistent;
        self
    }

    /// Tells the kernel if this sign-in through a provider created the account (SES-12).
    ///
    /// Such a sign-in is exempt from the device confirmation. Set `true` only if this same
    /// request wrote the user. A link to an account that exists is not a new account.
    #[must_use]
    pub fn new_account(mut self, new_account: bool) -> Self {
        self.new_account = new_account;
        self
    }

    /// Tells the kernel if the answer of the provider came in a cross-site form (SES-12).
    #[must_use]
    pub fn cross_site(mut self, cross_site: bool) -> Self {
        self.cross_site = cross_site;
        self
    }

    /// Tells the kernel which identity at the provider this sign-in used (SES-12).
    #[must_use]
    pub fn identity(mut self, identity: IdentityId) -> Self {
        self.identity = Some(identity);
        self
    }

    /// Tells the kernel if the authenticator verified the user for this passkey sign-in
    /// (PKY-10). Set `true` only if the flag UV of the signed authenticator data is set.
    #[must_use]
    pub fn user_verified(mut self, user_verified: bool) -> Self {
        self.user_verified = user_verified;
        self
    }
}

/// A kind of factor that answers a challenge (ARC-5, API-7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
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
    /// The token of the link that confirms an unknown browser (SES-10). The kernel verifies it.
    DeviceConfirmation,
    /// The same-site request that completes a sign-in through a provider that answers with a
    /// cross-site form (SES-12). It is not a second factor, and a gate cannot ask for it. The
    /// kernel completes it, with no verifier.
    ProviderSignIn,
    /// The enrollment of a TOTP factor by a user who must have a second factor (TFA-8). Only the
    /// kernel starts a challenge with it, and the route of the verification refuses it. A
    /// feature completes it with [`complete_enrollment`](crate::enrollment::complete_enrollment).
    TotpEnrollment,
}

impl FactorKind {
    /// Gives the stable name of the kind. It is the form of the API (API-7).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Totp => "totp",
            Self::RecoveryCode => "recovery_code",
            Self::EmailCode => "email_code",
            Self::Passkey => "passkey",
            Self::DeviceConfirmation => "device_confirmation",
            Self::ProviderSignIn => "provider_sign_in",
            Self::TotpEnrollment => "totp_enrollment",
        }
    }
}

impl Describe for FactorKind {
    fn describe() -> Schema {
        Schema::String
    }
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
    /// The user said "this was not me" for a sign-in on an unknown browser.
    /// A different person knows the password (SES-11) or controls an account of the user at a
    /// provider (SES-12). This is a security event.
    SignInDenied(UserId),
    /// An administrator banned a user (ADM-2). The end of the ban gives no event.
    UserBanned(UserId),
    /// The address of a user changed (CRD-6). A request for a change gives no event.
    EmailChanged(UserId),
    /// An administrator ended all sessions of a user (ADM-4). The user possibly had no session.
    UserSessionsRevoked(UserId),
}

/// Work of a feature that the maintenance call does (STO-9).
pub trait MaintenanceTask: MaybeSend + MaybeSync {
    /// Does the work that is due. The call can stop at each step, and two instances can run
    /// the task at the same time. Thus each step must be safe to do again.
    fn run<'a>(&'a self, cx: &'a Cx<'a>) -> BoxFuture<'a, Result<(), AuthError>>;
}

/// The management of the signing keys, for the command line tool and the application
/// (TOK-2, TOK-5, PLT-3).
///
/// No value of this trait contains a private key or a seed.
pub trait SigningKeys: MaybeSend + MaybeSync {
    /// Gives each signing key, from the oldest to the newest. The list includes the keys
    /// that are retired.
    fn list<'a>(&'a self, cx: &'a Cx<'a>) -> BoxFuture<'a, Result<Vec<SigningKeyInfo>, AuthError>>;

    /// Starts a rotation, and gives the new key.
    ///
    /// If a rotation is in progress, the function gives the key that is published already.
    fn rotate<'a>(&'a self, cx: &'a Cx<'a>) -> BoxFuture<'a, Result<SigningKeyInfo, AuthError>>;

    /// Registers the key `name` of the external signer, and starts a rotation to it (CRY-13).
    ///
    /// Gives `None` if the configuration has no external signer.
    fn register<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        name: &'a str,
    ) -> BoxFuture<'a, Result<Option<SigningKeyInfo>, AuthError>>;

    /// Revokes the key `kid` in an emergency. The key leaves the key set immediately.
    fn revoke<'a>(&'a self, cx: &'a Cx<'a>, kid: &'a str) -> BoxFuture<'a, Result<(), AuthError>>;

    /// Gives the size in bytes of a sample token for the active configuration (TOK-5).
    ///
    /// The function makes no token that is valid, and it writes nothing.
    fn sample_token_len<'a>(&'a self, cx: &'a Cx<'a>) -> BoxFuture<'a, Result<usize, AuthError>>;
}

/// The invitations that let a person create an account (ORG-3, ARC-13).
///
/// The feature that holds the invitations registers this contract. Thus a sign-up method does
/// not read the tables of the invitations.
pub trait Invitations: MaybeSend + MaybeSync {
    /// Gives `true` if an invitation to the address `email` operates at this time.
    ///
    /// With `token`, the invitation must have this token. The sign-up method made sure, or makes
    /// sure before it creates the account, that the person controls the address.
    fn operates<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        email: &'a Email,
        token: Option<&'a TokenDigest>,
    ) -> BoxFuture<'a, Result<bool, AuthError>>;

    /// Accepts the invitation with the token `token` for `user`, and gives the organization.
    ///
    /// The verified address of `user` must be the invited address. The function examines the
    /// invitation again.
    fn accept<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: &'a User,
        token: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<OrganizationId, AuthError>>;
}

/// The pending sign-up of a link, which a different feature can complete (PKY-13, CRD-4).
#[derive(Debug, Clone)]
pub struct SignUpLink {
    /// The challenge of the link. Only a claim of this challenge uses the link.
    pub challenge: ChallengeId,
    /// The expiry of the link.
    pub expires_at: Timestamp,
    /// The address of the sign-up. The link proves that the person controls it.
    pub email: Email,
    /// The display name of the sign-up, if the person gave one.
    pub name: Option<String>,
    /// The source of the account after the examination of the invitation (ORG-3, ARC-13).
    pub source: SignUpSource,
    /// The digest of the token of the invitation, if the invitation operates (ORG-3). Accept it
    /// for the new user before the sign-in.
    pub invitation: Option<TokenDigest>,
    /// `true` if the request can sign the new user in: the automatic sign-in is on, and the
    /// request comes from the browser that signed up (CRD-4, SES-11).
    pub signs_in: bool,
}

/// The pending sign-ups of the links of the credentials feature (PKY-13, ARC-5). The credentials
/// feature implements it. Thus the passkeys feature does not depend on the credentials feature.
///
/// Call [`sign_up_link`], not this trait.
pub trait SignUpLinks: MaybeSend + MaybeSync {
    /// Gives the pending sign-up of the link with the token `token`. The function does not use
    /// the link.
    ///
    /// # Errors
    ///
    /// Returns the errors of CRD-4: `invalid_token` for an unknown token and for the link of an
    /// existing user, `challenge_consumed` and `challenge_expired`. Returns
    /// `sign_up_not_permitted` if the mode does not permit the account (ORG-3, ARC-13), or an
    /// internal error.
    fn find<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        token: &'a SecretToken,
    ) -> BoxFuture<'a, Result<SignUpLink, AuthError>>;
}

/// The result of [`Administrators::add`] (ADM-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddedAdministrator {
    /// The user with this address has the role `admin`.
    Done,
    /// No user had the address. The call created the user with the role `admin`.
    Created {
        /// `true` if the server sent the link to set a password. With no credentials feature, or
        /// if the mailer failed, the user got no message.
        link_sent: bool,
    },
    /// The address of the user is not verified, and the user had no method to sign in. The user has
    /// the role `admin`, and the call made a new link to set a first password.
    Invited {
        /// `true` if the server sent the link. If the mailer failed, the user got no message.
        link_sent: bool,
    },
    /// The user with this address is deleted. The call wrote nothing.
    Deleted,
    /// The address of the user is not verified, and the user has a method to sign in. The call
    /// wrote nothing, because a different person can have this account. With no credentials
    /// feature, each address that is not verified gives this result.
    NotVerified,
}

/// The management of the administrators (ADM-1, ADM-4). The admin feature implements it.
///
/// The command `admin create` of the command line uses it (PLT-3).
pub trait Administrators: MaybeSend + MaybeSync {
    /// Gives the role `admin` to the user with the verified address `email`. The other global
    /// roles of the user stay.
    ///
    /// If no user has the address, the call creates the user with the role `admin`, and sends the
    /// link to set a password. It ignores the sign-up mode (ARC-13).
    ///
    /// If the address is not verified and the user has no method to sign in, the call gives the
    /// role and sends the link again. It sends the message only after it wrote the role.
    ///
    /// # Errors
    ///
    /// Returns `validation_failed` for an address that CRD-1 does not permit, the error of the
    /// `user_creating` hook, `rate_limited` at the limit of the recipient, `unavailable` with no
    /// mailer for the link, `conflict` if a different change occurred at the same time, or an
    /// internal error.
    fn add<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<AddedAdministrator, AuthError>>;
}

/// The access of an administrator to a management route of a different feature (ADM-1, OAP-11).
/// The admin feature implements it.
///
/// Thus a feature with management routes has no copy of the rules of ADM-1, and it does not
/// depend on the admin feature. Call [`administrator_access`], not this trait.
pub trait AdministratorAccess: MaybeSend + MaybeSync {
    /// Examines the request with all the rules of ADM-1 and gives the administrator.
    ///
    /// `permission` is the global permission, for example `oauth_client:list`. `changes` is
    /// `true` for a route that changes state. Such a route must have a fresh proof.
    ///
    /// # Errors
    ///
    /// Returns `unauthenticated` with no session, `permission_denied`,
    /// `reauthentication_required` with no second factor or no fresh proof, or an internal error.
    fn examine<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        permission: &'static str,
        changes: bool,
    ) -> BoxFuture<'a, Result<UserId, AuthError>>;
}

/// The link to set a first password of a new user (ADM-4).
///
/// The `Debug` form shows no token, because [`OutboundEmail`] hides its link.
#[derive(Debug, Clone)]
pub struct PasswordInvitation {
    /// The challenge of the link. The batch that creates the user also writes it (STO-3).
    pub challenge: Challenge,
    /// The message to the user. Send it only after the batch.
    pub message: OutboundEmail,
}

/// The links to set a password that an administrator sends (ADM-4). The credentials feature
/// implements it. Thus the admin feature does not depend on the credentials feature.
///
/// A link uses the challenge and the page of the password reset (CRD-5).
pub trait PasswordLinks: MaybeSend + MaybeSync {
    /// Makes the link to set a first password for the new user `user` at the time `at`. The
    /// function writes nothing and sends nothing. The link is valid for 7 days.
    ///
    /// # Errors
    ///
    /// Returns `conflict` for a user with no address, or an internal error.
    fn invitation(
        &self,
        cx: &Cx<'_>,
        user: &User,
        at: Timestamp,
    ) -> Result<PasswordInvitation, AuthError>;

    /// Sends a link to the active user `user`: a reset link to a user with a password, and the
    /// link to set a first password to each other user.
    ///
    /// The link ends the earlier links of the user. The message counts on the limit of the
    /// recipient (ARC-7).
    ///
    /// # Errors
    ///
    /// Returns `conflict` for a user with no address, and for a user with a method to sign in and
    /// an address that is not verified. Returns `unavailable` with no mailer, `rate_limited` at the
    /// limit of the recipient, `not_found` if the user was deleted at the same time, or an internal
    /// error.
    fn send<'a>(&'a self, cx: &'a Cx<'a>, user: &'a User) -> BoxFuture<'a, Result<(), AuthError>>;

    /// Makes the link to set a first password again, for the active user `user` with an address that
    /// is not verified. The function writes the challenge, but it does not send the message. The
    /// caller must send it.
    ///
    /// Gives `None`, and writes nothing, if the user has a method to sign in. The link ends the
    /// earlier links of the user. The message counts on the limit of the recipient (ARC-7).
    ///
    /// # Errors
    ///
    /// Returns the errors of [`PasswordLinks::send`]. The code `conflict` also shows that the user
    /// changed at the same time.
    fn invite_again<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: &'a User,
    ) -> BoxFuture<'a, Result<Option<OutboundEmail>, AuthError>>;
}

/// The restore and the purge of an organization by an administrator (ADM-4, STO-19). The
/// organizations feature implements it.
///
/// The events have the actor of the context. No function examines a permission.
pub trait DeletedOrganizations: MaybeSend + MaybeSync {
    /// Restores the deleted organization `organization`.
    ///
    /// # Errors
    ///
    /// Returns `not_found` if no deleted organization exists, `conflict` if it has no active
    /// owner, or an internal error.
    fn restore<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        organization: OrganizationId,
    ) -> BoxFuture<'a, Result<(), AuthError>>;

    /// Makes the plan of a purge of the deleted organization `organization`.
    ///
    /// # Errors
    ///
    /// Returns `conflict` for an organization that is not deleted, `not_found` for an unknown one,
    /// or an internal error.
    fn plan_purge<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        organization: OrganizationId,
    ) -> BoxFuture<'a, Result<CountedPlan, AuthError>>;

    /// Counts the rows again, compares them with the plan that the administrator sent back, and
    /// purges the organization.
    ///
    /// # Errors
    ///
    /// The errors of [`DeletedOrganizations::plan_purge`] and of [`CountedPlan::check`]. Returns
    /// `conflict` while a row of the application references the organization.
    fn purge<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        organization: OrganizationId,
        plan: &'a CountedPlan,
    ) -> BoxFuture<'a, Result<(), AuthError>>;
}

/// The contracts that the features register (ARC-5).
#[derive(Default)]
pub struct Contracts {
    sign_in_gates: Vec<Arc<dyn SignInGate>>,
    factor_verifiers: Vec<Arc<dyn FactorVerifier>>,
    credential_resolvers: Vec<Arc<dyn CredentialResolver>>,
    session_enrichers: Vec<Arc<dyn SessionEnricher>>,
    credential_locks: Vec<Arc<dyn CredentialLock>>,
    identity_unlinks: Vec<Arc<dyn IdentityUnlink>>,
    passkey_revocations: Vec<Arc<dyn PasskeyRevocation>>,
    listeners: Vec<Arc<dyn Listener>>,
    second_factor_statuses: Vec<Arc<dyn SecondFactorStatus>>,
    key_uses: Vec<Arc<dyn KeyUse>>,
    first_factor_statuses: Vec<Arc<dyn FirstFactorStatus>>,
    second_factor_skip_policies: Vec<Arc<dyn SecondFactorSkipPolicy>>,
    second_factor_requirements: Vec<Arc<dyn SecondFactorRequirement>>,
    second_factor_removals: Vec<Arc<dyn SecondFactorRemoval>>,
    password_verifiers: Vec<Arc<dyn PasswordVerifier>>,
    maintenance_tasks: Vec<Arc<dyn MaintenanceTask>>,
    signing_keys: Option<Arc<dyn SigningKeys>>,
    key_owner_policies: Vec<Arc<dyn KeyOwnerPolicy>>,
    active_keys: Option<Arc<dyn ActiveKeys>>,
    invitations: Option<Arc<dyn Invitations>>,
    account_statuses: Vec<Arc<dyn AccountStatus>>,
    administrators: Option<Arc<dyn Administrators>>,
    administrator_access: Option<Arc<dyn AdministratorAccess>>,
    password_links: Option<Arc<dyn PasswordLinks>>,
    deleted_organizations: Option<Arc<dyn DeletedOrganizations>>,
    sign_up_links: Option<Arc<dyn SignUpLinks>>,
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

    /// Registers a credential lock.
    pub fn credential_lock(&mut self, lock: Arc<dyn CredentialLock>) {
        self.credential_locks.push(lock);
    }

    /// Registers a listener.
    pub fn listener(&mut self, listener: Arc<dyn Listener>) {
        self.listeners.push(listener);
    }

    /// Registers a key use (CRY-3).
    pub fn key_use(&mut self, key_use: Arc<dyn KeyUse>) {
        self.key_uses.push(key_use);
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

    /// Gives the credential locks, in the sequence of registration.
    #[must_use]
    pub fn credential_locks(&self) -> &[Arc<dyn CredentialLock>] {
        &self.credential_locks
    }

    /// Gives the listeners, in the sequence of registration.
    #[must_use]
    pub fn listeners(&self) -> &[Arc<dyn Listener>] {
        &self.listeners
    }

    /// Registers the unlink of an identity at a provider (SES-12).
    pub fn identity_unlink(&mut self, unlink: Arc<dyn IdentityUnlink>) {
        self.identity_unlinks.push(unlink);
    }

    /// Gives the unlinks of an identity, in the sequence of registration.
    #[must_use]
    pub fn identity_unlinks(&self) -> &[Arc<dyn IdentityUnlink>] {
        &self.identity_unlinks
    }

    /// Registers a deletion of the passkeys that a user added during a denied sign-in (PKY-11).
    pub fn passkey_revocation(&mut self, revocation: Arc<dyn PasskeyRevocation>) {
        self.passkey_revocations.push(revocation);
    }

    /// Gives the registered deletions of the new passkeys.
    #[must_use]
    pub fn passkey_revocations(&self) -> &[Arc<dyn PasskeyRevocation>] {
        &self.passkey_revocations
    }

    /// Registers the value "the user has a second factor" of a feature (TFA-8).
    pub fn second_factor_status(&mut self, status: Arc<dyn SecondFactorStatus>) {
        self.second_factor_statuses.push(status);
    }

    /// Registers the value "the user has a first factor of this feature" (OAC-5).
    pub fn first_factor_status(&mut self, status: Arc<dyn FirstFactorStatus>) {
        self.first_factor_statuses.push(status);
    }

    /// Registers a rule "this user can never skip the second factor" (TFA-5, TFA-8).
    pub fn second_factor_skip_policy(&mut self, policy: Arc<dyn SecondFactorSkipPolicy>) {
        self.second_factor_skip_policies.push(policy);
    }

    /// Gives the rules "this user can never skip the second factor", in the sequence of
    /// registration.
    #[must_use]
    pub fn second_factor_skip_policies(&self) -> &[Arc<dyn SecondFactorSkipPolicy>] {
        &self.second_factor_skip_policies
    }

    /// Registers a rule "a second factor is necessary" (TFA-8).
    pub fn second_factor_requirement(&mut self, requirement: Arc<dyn SecondFactorRequirement>) {
        self.second_factor_requirements.push(requirement);
    }

    /// Registers the removal of the second factors of a feature (TFA-4).
    pub fn second_factor_removal(&mut self, removal: Arc<dyn SecondFactorRemoval>) {
        self.second_factor_removals.push(removal);
    }

    /// Gives the removals of the second factors, in the sequence of registration.
    #[must_use]
    pub fn second_factor_removals(&self) -> &[Arc<dyn SecondFactorRemoval>] {
        &self.second_factor_removals
    }

    /// Registers the check of a password for a step-up (SES-5).
    pub fn password_verifier(&mut self, verifier: Arc<dyn PasswordVerifier>) {
        self.password_verifiers.push(verifier);
    }

    /// Gives the checks of a password, in the sequence of registration.
    #[must_use]
    pub fn password_verifiers(&self) -> &[Arc<dyn PasswordVerifier>] {
        &self.password_verifiers
    }

    /// Registers a task of the maintenance call (STO-9).
    pub fn maintenance_task(&mut self, task: Arc<dyn MaintenanceTask>) {
        self.maintenance_tasks.push(task);
    }

    /// Gives the tasks of the maintenance call, in the sequence of registration.
    #[must_use]
    pub fn maintenance_tasks(&self) -> &[Arc<dyn MaintenanceTask>] {
        &self.maintenance_tasks
    }

    /// Registers the management of the signing keys (TOK-2, PLT-3). Only the tokens feature
    /// has signing keys.
    pub fn manage_signing_keys(&mut self, keys: Arc<dyn SigningKeys>) {
        self.signing_keys = Some(keys);
    }

    /// Gives the management of the signing keys, or `None` if no feature has signing keys.
    #[must_use]
    pub fn signing_keys(&self) -> Option<&dyn SigningKeys> {
        self.signing_keys.as_deref()
    }

    /// Registers the rules for the API keys of one kind of principal (AKY-3).
    ///
    /// Each kind has one policy. `build` refuses a second policy for the same kind (ARC-10).
    pub fn key_owner_policy(&mut self, policy: Arc<dyn KeyOwnerPolicy>) {
        self.key_owner_policies.push(policy);
    }

    /// Gives the rules for the API keys of the kind `kind`. Gives `None` if no feature
    /// registered a policy for the kind (AKY-3). An `Auth` value never has two policies for one
    /// kind, because `build` refuses them (ARC-10).
    #[must_use]
    pub fn policy_of(&self, kind: &PrincipalKind) -> Option<&dyn KeyOwnerPolicy> {
        self.key_owner_policies
            .iter()
            .find(|policy| policy.kind() == *kind)
            .map(|policy| &**policy)
    }

    /// Gives each kind that has more than one policy, one time for each kind (ARC-10).
    pub(crate) fn duplicate_policy_kinds(&self) -> Vec<PrincipalKind> {
        let (mut known, mut duplicates) = (Vec::new(), Vec::new());
        for policy in &self.key_owner_policies {
            let kind = policy.kind();
            let list = if known.contains(&kind) {
                &mut duplicates
            } else {
                &mut known
            };
            if !list.contains(&kind) {
                list.push(kind);
            }
        }
        duplicates
    }

    /// Registers the count of the active API keys of a user (AKY-1). Only the feature of the
    /// API keys has this count.
    pub fn count_keys_with(&mut self, keys: Arc<dyn ActiveKeys>) {
        self.active_keys = Some(keys);
    }

    /// Gives the count of the active API keys, or `None` if no feature has API keys.
    #[must_use]
    pub fn active_keys(&self) -> Option<&dyn ActiveKeys> {
        self.active_keys.as_deref()
    }

    /// Registers the invitations (ORG-3). Only the organizations feature has invitations.
    pub fn manage_invitations(&mut self, invitations: Arc<dyn Invitations>) {
        self.invitations = Some(invitations);
    }

    /// Gives the invitations, or `None` if no feature has invitations.
    #[must_use]
    pub fn invitations(&self) -> Option<&dyn Invitations> {
        self.invitations.as_deref()
    }

    /// Registers the management of the administrators (ADM-4). Only the admin feature has it.
    pub fn manage_administrators(&mut self, administrators: Arc<dyn Administrators>) {
        self.administrators = Some(administrators);
    }

    /// Gives the management of the administrators, or `None` with no admin feature.
    #[must_use]
    pub fn administrators(&self) -> Option<&dyn Administrators> {
        self.administrators.as_deref()
    }

    /// Registers the access of an administrator (ADM-1, OAP-11). Only the admin feature has it.
    pub fn examine_administrators_with(&mut self, access: Arc<dyn AdministratorAccess>) {
        self.administrator_access = Some(access);
    }

    /// Registers the links to set a password (ADM-4). Only the credentials feature has them.
    pub fn send_password_links(&mut self, links: Arc<dyn PasswordLinks>) {
        self.password_links = Some(links);
    }

    /// Gives the links to set a password, or `None` with no credentials feature.
    #[must_use]
    pub fn password_links(&self) -> Option<&dyn PasswordLinks> {
        self.password_links.as_deref()
    }

    /// Registers the restore and the purge of organizations (ADM-4). Only the organizations
    /// feature has them.
    pub fn manage_deleted_organizations(&mut self, organizations: Arc<dyn DeletedOrganizations>) {
        self.deleted_organizations = Some(organizations);
    }

    /// Gives the restore and the purge of organizations, or `None` with no organizations feature.
    #[must_use]
    pub fn deleted_organizations(&self) -> Option<&dyn DeletedOrganizations> {
        self.deleted_organizations.as_deref()
    }

    /// Registers the pending sign-ups of the links (PKY-13). Only the credentials feature has them.
    pub fn find_sign_up_links_with(&mut self, links: Arc<dyn SignUpLinks>) {
        self.sign_up_links = Some(links);
    }

    /// Registers the value "the account of the user is disabled" of a feature (ADM-2).
    pub fn account_status(&mut self, status: Arc<dyn AccountStatus>) {
        self.account_statuses.push(status);
    }

    /// Gives the key uses, in the sequence of registration.
    #[must_use]
    pub fn key_uses(&self) -> &[Arc<dyn KeyUse>] {
        &self.key_uses
    }
}

/// Gives `true` if a feature says that `user` has an active second factor (TFA-8).
///
/// With no feature that gives the value, no user has a second factor.
///
/// # Errors
///
/// Returns the error of a feature, for example an internal error of its store.
pub async fn has_second_factor(cx: &Cx<'_>, user: UserId) -> Result<bool, AuthError> {
    for status in &cx.auth().contracts().second_factor_statuses {
        if status.has_second_factor(cx, user).await? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Gives `true` if a feature says that `user` turned on the passkey as a second factor (PKY-12).
///
/// With no feature that gives the value, no user has the choice.
///
/// # Errors
///
/// Returns the error of a feature, for example an internal error of its store.
pub async fn has_passkey_choice(cx: &Cx<'_>, user: UserId) -> Result<bool, AuthError> {
    for status in &cx.auth().contracts().second_factor_statuses {
        if status.has_passkey_choice(cx, user).await? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Makes sure that the account of `user` is not disabled at this time (ADM-2).
///
/// With no feature that gives the value, no account is disabled.
///
/// # Errors
///
/// Returns `account_disabled` with the end time, if there is one, and the error of a feature.
/// In the two cases, the caller must refuse its operation.
pub async fn check_account(cx: &Cx<'_>, user: UserId) -> Result<(), AuthError> {
    for status in &cx.auth().contracts().account_statuses {
        if let Some(disabled) = status.disabled(cx, user).await? {
            return Err(disabled.into());
        }
    }
    Ok(())
}

/// Examines the access to a management operation, and gives the context of the action (OAP-11).
///
/// A call of the application itself must have no permission. Its context is the context of the
/// system. For a request, the admin feature examines the rules of ADM-1. Then the context has
/// the administrator as the actor of its events (PLT-2).
///
/// # Errors
///
/// Returns `unavailable` for a request with no admin feature, and the error of the contract.
pub async fn administrator_access<'a>(
    cx: &Cx<'a>,
    permission: &'static str,
    changes: bool,
) -> Result<Cx<'a>, AuthError> {
    if cx.is_system() {
        return Ok(Cx::system(cx.auth()));
    }
    let Some(access) = &cx.auth().contracts().administrator_access else {
        return Err(AuthError::new(ErrorCode::Unavailable));
    };
    let administrator = access.examine(cx, permission, changes).await?;
    Ok(Cx::administrator(cx, administrator))
}

impl From<Disabled> for AuthError {
    fn from(disabled: Disabled) -> Self {
        let error = Self::new(ErrorCode::AccountDisabled);
        match disabled.until {
            Some(until) => error.with_disabled_until(until),
            None => error,
        }
    }
}

/// Gives the rule "a second factor is necessary" for `user`: the strictest value of all
/// features (TFA-8).
///
/// With no feature that gives a rule, a second factor is not necessary.
///
/// # Errors
///
/// Returns the error of a feature. Then the caller must refuse its operation.
pub async fn second_factor_rule(cx: &Cx<'_>, user: UserId) -> Result<SecondFactorRule, AuthError> {
    let mut strictest = SecondFactorRule::NotNecessary;
    for requirement in &cx.auth().contracts().second_factor_requirements {
        strictest = strictest.max(requirement.rule(cx, user).await?);
    }
    Ok(strictest)
}

/// Gives the providers that `user` linked, from each feature (OAC-5).
pub(crate) async fn linked_providers(
    cx: &Cx<'_>,
    user: UserId,
) -> Result<Vec<ProviderView>, AuthError> {
    let mut providers = Vec::new();
    for status in &cx.auth().contracts().first_factor_statuses {
        providers.extend(status.linked_providers(cx, user).await?);
    }
    Ok(providers)
}

/// Gives the step-up methods that the features give for `user` (SES-5).
pub(crate) async fn step_up_offers(
    cx: &Cx<'_>,
    user: UserId,
) -> Result<Vec<StepUpOffer>, AuthError> {
    let mut offers = Vec::new();
    for status in &cx.auth().contracts().first_factor_statuses {
        offers.extend(status.step_up(cx, user).await?);
    }
    Ok(offers)
}

/// Gives the count of the passkeys of `user` that can sign in, from each feature (PKY-10).
///
/// Gives `None` if no feature has passkeys.
///
/// # Errors
///
/// Returns the error of a feature.
pub async fn passkey_count(cx: &Cx<'_>, user: UserId) -> Result<Option<u64>, AuthError> {
    let mut total: Option<u64> = None;
    for status in &cx.auth().contracts().first_factor_statuses {
        if let Some(count) = status.passkey_count(cx, user).await? {
            total = Some(total.unwrap_or(0).saturating_add(count));
        }
    }
    Ok(total)
}

/// Gives `true` if `user` has a first factor of a feature that is not `except` (OAC-5).
///
/// With no feature that gives the value, the user has no such factor. This is the safe
/// direction: the caller then keeps the last sign-in method.
///
/// # Errors
///
/// Returns the error of a feature, for example an internal error of its store.
pub async fn has_first_factor_outside(
    cx: &Cx<'_>,
    user: UserId,
    except: FeatureId,
) -> Result<bool, AuthError> {
    for status in &cx.auth().contracts().first_factor_statuses {
        if status.feature() != except && status.has_first_factor(cx, user).await? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Gives `true` if an invitation to the address `email` operates at this time (ORG-3).
///
/// With `token`, the invitation must have this token. With no feature that has invitations, no
/// invitation exists.
///
/// # Errors
///
/// Returns the error of the feature, for example an internal error of its store.
pub async fn invitation_operates(
    cx: &Cx<'_>,
    email: &Email,
    token: Option<&TokenDigest>,
) -> Result<bool, AuthError> {
    match cx.auth().contracts().invitations() {
        Some(invitations) => invitations.operates(cx, email, token).await,
        None => Ok(false),
    }
}

/// Accepts the invitation with the token `token` for `user`, and gives the organization (ORG-3).
///
/// Gives `None` with no feature that has invitations.
///
/// # Errors
///
/// Returns the error of the feature, for example `invalid_token` for an invitation that does not
/// operate.
pub async fn accept_invitation(
    cx: &Cx<'_>,
    user: &User,
    token: &TokenDigest,
) -> Result<Option<OrganizationId>, AuthError> {
    match cx.auth().contracts().invitations() {
        Some(invitations) => invitations.accept(cx, user, token).await.map(Some),
        None => Ok(None),
    }
}

/// Gives the pending sign-up of the link with the token `token` (PKY-13, CRD-4). The function
/// does not use the link.
///
/// # Errors
///
/// Returns the errors of [`SignUpLinks::find`], and `unavailable` with no feature that has the
/// links.
pub async fn sign_up_link(cx: &Cx<'_>, token: &SecretToken) -> Result<SignUpLink, AuthError> {
    match &cx.auth().contracts().sign_up_links {
        Some(links) => links.find(cx, token).await,
        None => Err(AuthError::new(ErrorCode::Unavailable)),
    }
}

/// Gives the source of a sign-up that has no invitation token (ARC-13): a first sign-in through
/// a provider, or an email link that creates accounts.
///
/// The caller must make sure that the person controls the address `email` before it creates the
/// account. In the invitation-only mode, an open invitation to the address gives
/// [`SignUpSource::Invitation`]. In each other case, the source is [`SignUpSource::SignUp`].
///
/// # Errors
///
/// Returns the error of [`invitation_operates`].
pub async fn sign_up_source(cx: &Cx<'_>, email: &Email) -> Result<SignUpSource, AuthError> {
    let invited = cx.auth().sign_up_mode() == SignUpMode::InvitationOnly
        && invitation_operates(cx, email, None).await?;
    Ok(if invited {
        SignUpSource::Invitation
    } else {
        SignUpSource::SignUp
    })
}
