//! The repository trait of the passwordless feature (STO-2, STO-12).
//!
//! The feature holds no SQL. Each store crate implements this trait with its own SQL
//! files. Each method is one statement or one batch (STO-3).

use pqauth_core::challenge::Challenge;
use pqauth_core::ports::{BoxFuture, MaybeSend, MaybeSync};
use pqauth_core::session::{MethodRecord, Rotation, Session, SessionRows};
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::User;
use pqauth_crypto::mac::Tag;
use pqauth_types::{ChallengeId, Email, SessionId, Timestamp, UserId};

/// The flow row of an email sign-in that waits for its link or its code (STO-12, the
/// table `pqauth_pending_email_sign_ins`).
#[derive(Debug, Clone)]
pub struct PendingEmailSignIn {
    /// The address, as the user typed it.
    pub email: Email,
    /// The display name of a new user, if the user gave one (PWL-3).
    pub name: Option<String>,
    /// `false` for "do not remember me" (SES-2).
    pub persistent: bool,
    /// The digest of the secret that binds the sign-in to its browser (PWL-2, API-7).
    pub binding_digest: TokenDigest,
    /// The keyed MAC of the six-digit code and the version of its root key (CRY-7).
    /// `None` when the application did not relax the setting `same_device` (PWL-2).
    /// The store keeps the MAC in the column `code_mac` of the challenge.
    pub code: Option<Tag>,
}

/// The flow row of a handoff code (PWL-7, STO-12, the table `pqauth_handoffs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Handoff {
    /// The source session. A delete of the session deletes the row.
    pub session_id: SessionId,
    /// The PKCE challenge of the receiver: the SHA-256 digest of its verifier.
    pub code_challenge: [u8; 32],
}

/// An open handoff code with its source session (PWL-7).
#[derive(Debug, Clone)]
pub struct OpenHandoff {
    /// The identifier of the challenge of the code.
    pub challenge_id: ChallengeId,
    /// The PKCE challenge of the receiver.
    pub code_challenge: [u8; 32],
    /// The source session.
    pub session: Session,
    /// The methods of the source session.
    pub methods: Vec<MethodRecord>,
    /// The user of the source session.
    pub user: User,
}

/// An email code as a second factor, as the store keeps it (TFA-6, the table
/// `pqauth_second_factor_codes`).
#[derive(Debug, Clone)]
pub struct StoredCode {
    /// The address that got the code. The store keeps and gives its lowercase form.
    pub email: Email,
    /// The keyed MAC of the code and the version of its root key (CRY-7).
    pub code: Tag,
    /// The time when the code stops.
    pub expires_at: Timestamp,
}

/// The repository trait of the passwordless feature (STO-2).
pub trait PasswordlessStore: MaybeSend + MaybeSync {
    /// Finds the user with the address `email`. The store compares the lowercase form.
    /// One statement. Gives `None` for a deleted user (STO-19).
    fn find_user_by_email<'a>(
        &'a self,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<Option<User>, StoreError>>;

    /// Finds the deleted user with the address `email` (CRD-1, STO-19). One statement. The
    /// store compares the lowercase form. Gives `None` when no deleted user has the address.
    fn find_deleted_user_by_email<'a>(
        &'a self,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<Option<UserId>, StoreError>>;

    /// Makes the challenge and its flow row the only active email sign-in of the address
    /// (PWL-1). One batch (STO-2, STO-3).
    ///
    /// The batch ends each earlier challenge of an email sign-in for the address that does
    /// not expire before `challenge.created_at`. The new expiry of such a challenge is its
    /// own time of creation, thus no claim time can claim it. Then the batch writes the
    /// challenge with the MAC of the code, and the flow row. The store compares the lowercase form. A unique constraint lets one row of each
    /// address be the newest.
    ///
    /// Gives [`StoreError::Constraint`] when a concurrent batch for the same address wrote
    /// its newest row first. Then the batch writes no row.
    fn replace_email_sign_in<'a>(
        &'a self,
        challenge: &'a Challenge,
        pending: &'a PendingEmailSignIn,
    ) -> BoxFuture<'a, Result<(), StoreError>>;

    /// Finds the challenge with the secret digest `digest` and its flow row. One statement
    /// with a join (STO-15).
    ///
    /// Gives the row also if it expired or a caller consumed it. Gives `None` for the
    /// challenge of a deleted user (STO-19).
    fn find_email_sign_in_by_token<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<(Challenge, PendingEmailSignIn)>, StoreError>>;

    /// Finds the challenge `id` and its flow row. One statement with a join (STO-15).
    ///
    /// Gives the row also if it expired or a caller consumed it. Gives `None` for the
    /// challenge of a deleted user (STO-19).
    fn find_email_sign_in(
        &self,
        id: ChallengeId,
    ) -> BoxFuture<'_, Result<Option<(Challenge, PendingEmailSignIn)>, StoreError>>;

    /// Marks the address of the user `user` as verified at `at`, when the address of the
    /// user is still `email` (PWL-1, PWL-3). One conditional statement. The store compares
    /// the lowercase form.
    ///
    /// The statement keeps an earlier time, and it changes no deleted user (STO-19). Gives
    /// `true` when the address of the user is `email`, also if it is already verified.
    /// Gives `false` for a different address, and then the statement changes nothing.
    fn mark_email_verified<'a>(
        &'a self,
        user: UserId,
        email: &'a Email,
        at: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Writes the challenge and the flow row of a handoff code, and deletes the earlier code
    /// of the session `handoff.session_id` (PWL-7). One batch (STO-2, STO-3).
    ///
    /// Two batches of one session run one after the other. Thus one code of the session
    /// stays. Gives `false`, and writes nothing, when the source session is not valid at
    /// `challenge.created_at`. The session is valid when it is a session of
    /// `challenge.user_id`, it is not past one of its limits, and the user is not deleted
    /// (SES-2, STO-19).
    fn replace_handoff<'a>(
        &'a self,
        challenge: &'a Challenge,
        handoff: &'a Handoff,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Finds the handoff code with the secret digest `digest`, its source session, the
    /// methods and the user. One statement with joins (STO-15).
    ///
    /// Gives `None` for a code that expired or that a caller consumed. Gives `None` also when
    /// the source session is not valid at `now`.
    fn find_handoff<'a>(
        &'a self,
        digest: &'a TokenDigest,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Option<OpenHandoff>, StoreError>>;

    /// Claims the handoff code `challenge` at `now` and writes the new session `rows`, only
    /// if the session `source` is valid at `now` (PWL-7). One batch (STO-3).
    ///
    /// Gives `true` for exactly one caller. Gives `false`, and writes nothing, when the code
    /// is not open or when the source session is not valid. A revocation of each session of
    /// the user at the same time also deletes the new session, or this batch writes nothing.
    fn exchange_handoff<'a>(
        &'a self,
        challenge: ChallengeId,
        source: SessionId,
        rows: &'a SessionRows,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Writes the challenge and the flow row of a step-up link of the session `session`, and
    /// deletes the earlier link of the session (SES-5, the table `pqauth_pending_step_ups`).
    /// One batch (STO-2, STO-3).
    ///
    /// Two batches of one session run one after the other. Thus one link of the session
    /// stays. Gives `false`, and writes nothing, when the session is not a valid session of
    /// `challenge.user_id` at `challenge.created_at` (SES-2, STO-19), or when `email` is not
    /// the verified address of the user. The store compares the lowercase form.
    fn replace_step_up<'a>(
        &'a self,
        challenge: &'a Challenge,
        session: SessionId,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Finds the step-up link with the secret digest `digest`, and the session that asked for
    /// it. One statement with a join (STO-15).
    ///
    /// Gives the row also if it expired or a caller consumed it. Gives `None` for the
    /// challenge of a deleted user (STO-19).
    fn find_step_up<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<(Challenge, SessionId)>, StoreError>>;

    /// Claims the step-up link `challenge` at `now`, and applies `rotation` to its session
    /// `session`, only if the session has the token digest `old` (SES-3, SES-5). One batch
    /// (STO-3).
    ///
    /// Gives `true` for exactly one caller. Gives `false`, and writes nothing, when the link
    /// is not open, when the session is not valid at `now`, or when its token changed.
    fn complete_step_up<'a>(
        &'a self,
        challenge: ChallengeId,
        session: &'a Session,
        old: &'a TokenDigest,
        rotation: &'a Rotation,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Makes `code` the only email code of the sign-in challenge `challenge` of `user`
    /// (TFA-6). One batch (STO-3). It does not change the attempt counter of the challenge.
    ///
    /// Gives `false`, and writes nothing, when the challenge is not an open `sign_in_pending`
    /// challenge of `user` at `now`, or when `code.email` is not the verified address of the
    /// user. The store compares the lowercase form. A deleted user has no open challenge
    /// (STO-19).
    fn replace_sign_in_code<'a>(
        &'a self,
        challenge: ChallengeId,
        user: UserId,
        code: &'a StoredCode,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Finds the email code of the sign-in challenge `challenge` (TFA-6). One statement.
    ///
    /// Gives the code also if it expired. Gives `None` for a code of a step-up, and for the
    /// challenge of a deleted user (STO-19).
    fn find_sign_in_code(
        &self,
        challenge: ChallengeId,
    ) -> BoxFuture<'_, Result<Option<StoredCode>, StoreError>>;

    /// Writes the challenge and the email code of a step-up of the session `session`, and
    /// deletes the earlier code of the session (TFA-6, SES-5). One batch (STO-2, STO-3). It
    /// does not change the step-up link of the session.
    ///
    /// Two batches of one session run one after the other. Thus one code of the session
    /// stays. Gives `false`, and writes nothing, in the same conditions as
    /// [`PasswordlessStore::replace_step_up`].
    fn replace_step_up_code<'a>(
        &'a self,
        challenge: &'a Challenge,
        session: SessionId,
        code: &'a StoredCode,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Finds the email code of a step-up of the session `session`, with its challenge (TFA-6).
    /// One statement with a join (STO-15).
    ///
    /// Gives the row also if it expired or a caller consumed it. Gives `None` for the
    /// challenge of a deleted user (STO-19).
    fn find_step_up_code(
        &self,
        session: SessionId,
    ) -> BoxFuture<'_, Result<Option<(Challenge, StoredCode)>, StoreError>>;
}
