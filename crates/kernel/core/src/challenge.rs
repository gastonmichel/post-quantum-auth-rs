//! The challenge store for single-use secrets with a short life (ARC-6, STO-12).
//!
//! Each row has a purpose, an owner, a token digest, an attempt counter, an
//! expiry and a consumed marker. The data of a flow is in a typed table of
//! its owner (STO-12). The kernel owns the table `pqauth_pending_sign_ins`.

use pqauth_types::{ChallengeId, DeviceId, IdentityId, Timestamp, UserId};

use crate::contracts::FactorKind;
use crate::ports::{BoxFuture, MaybeSend, MaybeSync};
use crate::session::MethodRecord;
use crate::store::{StoreError, TokenDigest};

/// The purpose of a challenge. A closed set (STO-13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ChallengePurpose {
    /// A sign-in that waits for a second factor.
    SignInPending,
    /// A sign-in that waits for the confirmation of an unknown browser (SES-10).
    DeviceConfirmation,
    /// A password reset.
    PasswordReset,
    /// The verification of an address (CRD-4).
    EmailVerification,
    /// A sign-in with an email link or an email code (PWL-1).
    EmailSignIn,
    /// The link to the new address of an email change (CRD-6).
    EmailChangeVerify,
    /// The link to the old address of an email change (CRD-6).
    EmailChangeApprove,
    /// An authorization request at an OAuth provider that waits for its callback (OAC-1).
    OAuthState,
    /// A handoff code that waits for its exchange (PWL-7).
    Handoff,
    /// A step-up that waits for its email link (SES-5).
    StepUp,
    /// An authorization request of a client of the OAuth provider that waits for the user
    /// (OAP-7).
    OAuthAuthorizationRequest,
    /// An authorization code of the OAuth provider that waits for its exchange (OAP-7).
    OAuthAuthorizationCode,
    /// A logout request of a client of the OAuth provider that waits for the user (OAP-14).
    OAuthLogoutRequest,
    /// The registration of a passkey that waits for the response of the browser (PKY-9).
    PasskeyRegistration,
    /// A passkey sign-in that waits for the assertion of the browser (PKY-10). It has no user.
    PasskeySignIn,
    /// A passkey as the second factor of a pending sign-in that waits for the assertion of the
    /// browser (PKY-12).
    PasskeySecondFactor,
    /// A passkey step-up of a session that waits for the assertion of the browser (PKY-12).
    PasskeyStepUp,
    /// A sign-up with a passkey that waits for the response of the browser (PKY-13). It has no
    /// user, because the user does not exist.
    PasskeySignUp,
    /// A sign-in with an ID token from the client that waits for the token (OAC-14). The secret
    /// digest is the digest of the nonce. It has no user and no provider.
    IdTokenSignIn,
}

impl ChallengePurpose {
    /// Gives the value of the `purpose` column.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SignInPending => "sign_in_pending",
            Self::DeviceConfirmation => "device_confirmation",
            Self::PasswordReset => "password_reset",
            Self::EmailVerification => "email_verification",
            Self::EmailSignIn => "email_sign_in",
            Self::EmailChangeVerify => "email_change_verify",
            Self::EmailChangeApprove => "email_change_approve",
            Self::OAuthState => "oauth_state",
            Self::Handoff => "handoff",
            Self::StepUp => "step_up",
            Self::OAuthAuthorizationRequest => "oauth_authorization_request",
            Self::OAuthAuthorizationCode => "oauth_authorization_code",
            Self::OAuthLogoutRequest => "oauth_logout_request",
            Self::PasskeyRegistration => "passkey_registration",
            Self::PasskeySignIn => "passkey_sign_in",
            Self::PasskeySecondFactor => "passkey_second_factor",
            Self::PasskeyStepUp => "passkey_step_up",
            Self::PasskeySignUp => "passkey_sign_up",
            Self::IdTokenSignIn => "id_token_sign_in",
        }
    }
}

/// A challenge row (the table `pqauth_challenges`).
#[derive(Debug, Clone)]
pub struct Challenge {
    /// The identifier. It is not a secret (STO-5).
    pub id: ChallengeId,
    /// The purpose.
    pub purpose: ChallengePurpose,
    /// The user of the flow.
    pub user_id: Option<UserId>,
    /// The digest of the token of the challenge, if it has one (CRY-5).
    pub secret_digest: Option<TokenDigest>,
    /// The count of wrong answers.
    pub attempts: u32,
    /// The limit of wrong answers. At this count, the challenge is consumed (CRY-7).
    pub max_attempts: u32,
    /// The time of creation.
    pub created_at: Timestamp,
    /// The expiry.
    pub expires_at: Timestamp,
    /// The time when a caller consumed the challenge, if a caller did.
    pub consumed_at: Option<Timestamp>,
    /// The mark of a deny (SES-11). `None` if no deny marked the challenge.
    /// `Some(true)` if a caller consumed the challenge before the deny, thus
    /// if the sign-in completed. The kernel never writes it on creation.
    pub denied_after_sign_in: Option<bool>,
}

/// The flow row of a pending sign-in (STO-12, the table `pqauth_pending_sign_ins`).
#[derive(Debug, Clone)]
pub struct PendingSignIn {
    /// The first method, its strength and its time.
    pub first: MethodRecord,
    /// `false` for "do not remember me".
    pub persistent: bool,
    /// The known device of the browser, if the browser has one.
    pub known_device: Option<DeviceId>,
    /// The digest of the binding secret (API-7).
    pub binding_digest: TokenDigest,
    /// The factor kinds that can answer the challenge (TFA-1). Never empty.
    pub factors: Vec<FactorKind>,
    /// The identity at the provider that the sign-in used (SES-12). `None` for each other
    /// first method. The identity can be gone, because its table belongs to a feature.
    pub identity: Option<IdentityId>,
}

/// The repository trait of the challenge tables (ARC-6, STO-2).
///
/// Each method is one SQL statement or one batch (STO-3).
pub trait ChallengeStore: MaybeSend + MaybeSync {
    /// Writes a challenge with no flow row.
    fn create_challenge<'a>(
        &'a self,
        challenge: &'a Challenge,
    ) -> BoxFuture<'a, Result<(), StoreError>>;

    /// Ends the earlier challenges of the user of `challenge` with the same purpose at
    /// `challenge.created_at`, then writes `challenge` with no flow row. One batch (CRD-5,
    /// SES-11, STO-3).
    ///
    /// Two batches of one user and purpose run one after the other. Thus one challenge of
    /// the user and purpose stays open. Gives [`StoreError::Constraint`], and writes
    /// nothing, for a challenge with no user.
    fn replace_challenge<'a>(
        &'a self,
        challenge: &'a Challenge,
    ) -> BoxFuture<'a, Result<(), StoreError>>;

    /// Writes the challenge and its pending sign-in row. One batch (STO-12).
    fn create_pending_sign_in<'a>(
        &'a self,
        challenge: &'a Challenge,
        pending: &'a PendingSignIn,
    ) -> BoxFuture<'a, Result<(), StoreError>>;

    /// Finds a challenge and its pending sign-in row. One statement with a join (STO-15).
    ///
    /// Gives the row also if it expired or a caller consumed it.
    fn find_pending_sign_in(
        &self,
        id: ChallengeId,
    ) -> BoxFuture<'_, Result<Option<(Challenge, PendingSignIn)>, StoreError>>;

    /// Claims the challenge: one conditional update (ARC-6, STO-3).
    ///
    /// The update sets `consumed_at` to `now` only if the challenge is not
    /// consumed and does not expire before `now`. Gives `true` for exactly one caller.
    fn claim_challenge(
        &self,
        id: ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Ends the challenge at `now`: one conditional update (SES-11).
    ///
    /// The update sets `expires_at` to `now` only if the challenge does not
    /// expire before `now`. It does not examine `consumed_at`. Gives `true`
    /// for exactly one caller.
    fn expire_challenge(
        &self,
        id: ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Marks the challenge as denied and consumes it: one conditional update (SES-11).
    ///
    /// The update changes the row only if the challenge does not expire before
    /// `now`. The first mark is `true` if `consumed_at` is set, and `false` if
    /// not. A later update keeps the first mark. The update sets `consumed_at`
    /// to `now` if it is not set. Thus no claim wins after the mark. Gives the
    /// mark, or `None` for an unknown or expired challenge.
    fn deny_challenge(
        &self,
        id: ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Option<bool>, StoreError>>;

    /// Marks each sign-in challenge of `user` as denied: one statement (SES-11).
    ///
    /// The statement applies the rules of `deny_challenge` to each challenge
    /// of `user` with the purpose `sign_in_pending`, `device_confirmation`,
    /// `email_sign_in` (PWL-1), `handoff` (PWL-7), `step_up` (SES-5),
    /// `passkey_registration` (PKY-9), `passkey_second_factor` or `passkey_step_up` (PKY-12).
    ///
    /// There is one difference: the statement also marks a claimed challenge
    /// after its expiry, because its sign-in can still be in progress. An
    /// expired challenge that no caller claimed stays.
    fn deny_sign_ins(&self, user: UserId, now: Timestamp) -> BoxFuture<'_, Result<(), StoreError>>;

    /// Marks each email sign-in challenge, each step-up link, each pending provider sign-in and
    /// each pending enrollment of `user` as denied: one statement (PWL-1, SES-5, SES-11, SES-12,
    /// TFA-8).
    ///
    /// The statement applies the rules of `deny_challenge` to each challenge of `user` with
    /// the purpose `email_sign_in` or `step_up`, and to each challenge with the purpose
    /// `sign_in_pending` whose one factor is `provider_sign_in` or `totp_enrollment`. It keeps
    /// each other challenge of `user` (TFA-7).
    /// As `deny_sign_ins`, it also marks a claimed challenge after its expiry.
    fn deny_email_sign_ins(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<(), StoreError>>;

    /// Counts one wrong answer: one conditional update (ARC-6, CRY-7).
    ///
    /// The update adds one to `attempts` only if the challenge is not
    /// consumed, does not expire before `now` and is below its limit. The
    /// update that reaches the limit also sets `consumed_at`. Gives `true` if
    /// the store counted the answer.
    fn count_failure(
        &self,
        id: ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>>;
}
