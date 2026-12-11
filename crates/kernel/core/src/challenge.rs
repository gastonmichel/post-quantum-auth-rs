//! The challenge store for single-use secrets with a short life (ARC-6, STO-12).
//!
//! Each row has a purpose, an owner, a token digest, an attempt counter, an
//! expiry and a consumed marker. The data of a flow is in a typed table of
//! its owner (STO-12). The kernel owns the table `pqauth_pending_sign_ins`.

use pqauth_types::{ChallengeId, DeviceId, Timestamp, UserId};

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
}

impl ChallengePurpose {
    /// Gives the value of the `purpose` column.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SignInPending => "sign_in_pending",
            Self::DeviceConfirmation => "device_confirmation",
            Self::PasswordReset => "password_reset",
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
