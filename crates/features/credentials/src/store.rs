//! The repository trait of the credentials feature (STO-2, STO-12).
//!
//! The feature holds no SQL. Each store crate implements this trait with its
//! own SQL files. Each method is one statement or one batch (STO-3).

use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::ports::{BoxFuture, MaybeSend, MaybeSync};
use pqauth_core::store::{Committed, StoreError, TokenDigest};
use pqauth_core::user::User;
use pqauth_crypto::password::PasswordHash;
use pqauth_types::{ChallengeId, Email, SessionId, Timestamp, UserId};

/// The flow row of a sign-up that waits for the verification of its address
/// (STO-12, the table `pqauth_pending_sign_ups`).
#[derive(Debug, Clone)]
pub struct PendingSignUp {
    /// The address, as the user typed it.
    pub email: Email,
    /// The display name, if the user gave one.
    pub name: Option<String>,
    /// The digest of the invitation token, if the request had one (ORG-3).
    pub invitation_digest: Option<TokenDigest>,
    /// The digest of the secret that binds the sign-up to its browser (CRD-4).
    pub binding_digest: TokenDigest,
}

/// The flow row of an email change (CRD-6, STO-12, the table
/// `pqauth_pending_email_changes`). Each user has one row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingEmailChange {
    /// The user that changes the address.
    pub user_id: UserId,
    /// The new address, as the user typed it.
    pub email: Email,
    /// The challenge of the link to the new address.
    pub verify: ChallengeId,
    /// The challenge of the link to the old address. `None` when the old address was never
    /// verified.
    pub approve: Option<ChallengeId>,
    /// The session that asked for the change. The change keeps this session.
    pub session: Option<SessionId>,
}

/// The result of an answer to a link of an email change (CRD-6).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EmailChangeStep {
    /// The claim failed: a caller consumed the link, or the link expired. No row changed.
    NotClaimed,
    /// The pending change of the user does not hold the link. A new request replaced it.
    /// No row changed.
    Replaced,
    /// The batch consumed the link. The other link waits for its answer.
    Waiting,
    /// The batch consumed the link and applied the change.
    Applied {
        /// The address before the change.
        old: Option<Email>,
        /// The new address.
        new: Email,
        /// The identifiers of the deleted sessions.
        revoked: Vec<SessionId>,
    },
}

/// The result of a completed password reset (CRD-5, ADM-4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedReset {
    /// The identifiers of the deleted sessions.
    pub revoked: Vec<SessionId>,
    /// `true` if this batch verified the address. `false` if the address was already verified.
    /// Thus only one request emits the event of the verification.
    pub email_verified: bool,
}

/// The password row of a user (the table `pqauth_passwords`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPassword {
    /// The password hash: an Argon2id PHC string (CRY-9).
    pub hash: PasswordHash,
    /// The root key version of the pepper, or `None` without a pepper (CRY-9).
    pub pepper_version: Option<u32>,
    /// The time when a reset became necessary, if one is necessary (SES-11).
    pub reset_required_at: Option<Timestamp>,
    /// The time of the last change.
    pub updated_at: Timestamp,
}

/// The repository trait of the credentials feature (STO-2).
pub trait CredentialStore: MaybeSend + MaybeSync {
    /// Finds the user with the address `email`. The store compares the
    /// lowercase form. One statement. Gives `None` for a deleted user (STO-19).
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

    /// Writes the challenge and its pending sign-up row. One batch (STO-12).
    fn create_pending_sign_up<'a>(
        &'a self,
        challenge: &'a Challenge,
        pending: &'a PendingSignUp,
    ) -> BoxFuture<'a, Result<(), StoreError>>;

    /// Makes the challenge and its pending sign-up row the only active sign-up of the
    /// address (CRD-4). One batch (STO-2, STO-3).
    ///
    /// The batch ends at `challenge.created_at` each earlier challenge of a pending
    /// sign-up for the address. Then it writes the two rows. The store compares the
    /// lowercase form. A unique constraint lets one row of each address be the newest.
    ///
    /// Gives [`StoreError::Constraint`] when a concurrent batch for the same address
    /// wrote its newest row first. Then the batch writes no row.
    fn replace_pending_sign_up<'a>(
        &'a self,
        challenge: &'a Challenge,
        pending: &'a PendingSignUp,
    ) -> BoxFuture<'a, Result<(), StoreError>>;

    /// Finds the newest pending sign-up of the address `email` and its challenge (CRD-4). One
    /// statement with a join (STO-15).
    ///
    /// The newest row is the row of the last [`replace_pending_sign_up`]. A row of
    /// `create_pending_sign_up` is never the newest row. The store compares the lowercase form.
    /// Gives the row also if it expired or a caller consumed it.
    ///
    /// [`replace_pending_sign_up`]: Self::replace_pending_sign_up
    fn find_newest_pending_sign_up<'a>(
        &'a self,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<Option<(Challenge, PendingSignUp)>, StoreError>>;

    /// Replaces the pending sign-up `earlier` with the challenge and its pending sign-up row, as
    /// [`replace_pending_sign_up`] does (CRD-4). One batch (STO-2, STO-3).
    ///
    /// The batch writes only if `earlier` is the newest pending sign-up of the address, no
    /// caller consumed it, and no account has the address. An account that is deleted also
    /// has its address (CRD-1). An expired sign-up is not an obstacle. The batch examines this
    /// under the locks of its write. Thus a concurrent sign-up or a concurrent verification
    /// comes fully before the batch or fully after it.
    ///
    /// Gives `true` if the batch wrote the rows. Gives `false` if not, and then no row changes.
    ///
    /// [`replace_pending_sign_up`]: Self::replace_pending_sign_up
    fn renew_pending_sign_up<'a>(
        &'a self,
        earlier: ChallengeId,
        challenge: &'a Challenge,
        pending: &'a PendingSignUp,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Finds the challenge with the secret digest `digest` and its pending
    /// sign-up row. One statement with a join (STO-15).
    ///
    /// Gives the row also if it expired or a caller consumed it.
    fn find_pending_sign_up<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<(Challenge, PendingSignUp)>, StoreError>>;

    /// Ends at `now` each challenge of a pending sign-up for the address
    /// `email` (CRD-4). One statement. The store compares the lowercase form.
    ///
    /// The statement changes only a challenge that does not expire before `now`.
    fn expire_pending_sign_ups<'a>(
        &'a self,
        email: &'a Email,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>>;

    /// Writes the principal, the user and the password of the user. One batch (STO-3, STO-20).
    ///
    /// Gives [`StoreError::Constraint`] when a user with the same identifier
    /// or the same address exists. Then the batch writes no row.
    fn create_user_with_password<'a>(
        &'a self,
        user: &'a User,
        password: &'a StoredPassword,
        created_at: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>>;

    /// Finds the password of the user `user`. One statement. Gives `None` for
    /// a user with no password and for a deleted user (STO-19).
    fn find_password(
        &self,
        user: UserId,
    ) -> BoxFuture<'_, Result<Option<StoredPassword>, StoreError>>;

    /// Writes the password of the user `user`, who has no password. One statement (CRD-6).
    ///
    /// Gives [`StoreError::Constraint`] when the user has a password or does not exist.
    /// Then the statement writes no row.
    fn create_password<'a>(
        &'a self,
        user: UserId,
        password: &'a StoredPassword,
    ) -> BoxFuture<'a, Result<(), StoreError>>;

    /// Marks the password of the user `user` as not usable until a reset (SES-11, ARC-5).
    /// One statement.
    ///
    /// The statement keeps an earlier mark. Thus a second call changes nothing. A user
    /// with no password gets no row.
    fn require_password_reset(
        &self,
        user: UserId,
        at: Timestamp,
    ) -> BoxFuture<'_, Result<(), StoreError>>;

    /// Replaces the password hash `old` of the user `user` with the hash of `new` (CRY-9).
    /// One conditional statement.
    ///
    /// The statement writes the hash, the pepper version and the time of `new`. It keeps
    /// `reset_required_at`. It changes the row only if the stored hash is `old`. Thus a
    /// concurrent change of the password wins. Gives `true` if the statement wrote the row.
    fn rehash_password<'a>(
        &'a self,
        user: UserId,
        old: &'a PasswordHash,
        new: &'a StoredPassword,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Finds the challenge with the secret digest `digest` and the purpose `purpose`, for a
    /// user that is not deleted (STO-19). One statement.
    ///
    /// A challenge with no user is not found. Gives the row also if it expired or a caller
    /// consumed it. The flows of this method have no flow row (STO-12).
    fn find_user_challenge<'a>(
        &'a self,
        digest: &'a TokenDigest,
        purpose: ChallengePurpose,
    ) -> BoxFuture<'a, Result<Option<Challenge>, StoreError>>;

    /// Marks the address of the user `user` as verified at `at` (CRD-4, SES-11). One
    /// statement. The statement keeps an earlier time, and it changes no deleted user
    /// (STO-19). Gives `true` only if the statement changed the row.
    fn mark_email_verified(
        &self,
        user: UserId,
        at: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Replaces the password of the user `user` with `new`, and writes its reset mark
    /// (CRD-5, CRD-6). One statement. Gives `false` if the user has no password row.
    fn replace_password<'a>(
        &'a self,
        user: UserId,
        new: &'a StoredPassword,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Replaces the password hash `old` of the user `user` with `new` (CRD-6, SES-11). One
    /// conditional statement.
    ///
    /// The statement changes the row only if the stored hash is `old` and the row has no
    /// reset mark. Thus a concurrent reset or deny wins. Gives `true` if the statement
    /// wrote the row.
    fn replace_unchanged_password<'a>(
        &'a self,
        user: UserId,
        old: &'a PasswordHash,
        new: &'a StoredPassword,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Completes the password reset of the challenge `challenge` for the user `user` (CRD-5,
    /// SES-6, SES-11). One batch (STO-3).
    ///
    /// The batch claims the challenge at `now`, as `claim_challenge` does. Then it replaces
    /// the password of the user with `password`, or it writes a first password. If the address
    /// of the user was not verified, the batch marks it as verified at `now`, because the link
    /// went to this address (ADM-4). It keeps an earlier time of verification. Then it
    /// writes the deny mark on each sign-in challenge of the user, as `deny_sign_ins` does,
    /// and it ends each other open reset link of the user. Last, it deletes each session and
    /// each known device of the user.
    ///
    /// Gives the deleted sessions, and if this batch verified the address. Gives `None` when the
    /// claim fails, and then the batch writes no row. If a step fails, the batch writes no row, and the
    /// challenge stays open.
    fn complete_password_reset<'a>(
        &'a self,
        challenge: ChallengeId,
        user: UserId,
        password: &'a StoredPassword,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Option<CompletedReset>, StoreError>>;

    /// Does the batch of [`complete_password_reset`](Self::complete_password_reset), and gives the result of the commit also if
    /// a row is not readable (STO-3).
    ///
    /// An error means that the store did not confirm a commit. [`Committed`] gives the full rule.
    ///
    /// The default is correct for a store that reads the rows before its commit. A store that
    /// reads the rows after its commit must implement this function.
    fn complete_password_reset_committed<'a>(
        &'a self,
        challenge: ChallengeId,
        user: UserId,
        password: &'a StoredPassword,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Committed<Option<CompletedReset>>, StoreError>> {
        Box::pin(async move {
            self.complete_password_reset(challenge, user, password, now)
                .await
                .map(Committed::readable)
        })
    }

    /// Counts the password rows with the pepper version `version` (CRY-3, CRY-9). One
    /// statement. A row with no pepper version is not counted. The row of a deleted user
    /// is counted, because it uses the version until the purge (STO-19).
    fn count_passwords_with_pepper_version(
        &self,
        version: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>>;

    /// Completes the password change of the user `user` (CRD-6, CRD-5, SES-6, SES-11). One
    /// batch (STO-3).
    ///
    /// The batch replaces the password hash `old` with `new`, as `replace_unchanged_password`
    /// does. Then, at `new.updated_at`, it writes the deny mark on each sign-in challenge of
    /// the user, as `deny_sign_ins` does, and it ends each open reset link of the user. Last,
    /// it deletes each session of the user but `keep`. The known devices stay.
    ///
    /// Gives the identifiers of the deleted sessions. Gives `None` when the stored row is not
    /// the row that the flow read, and then the batch writes no row. If a step fails, the
    /// batch writes no row.
    fn complete_password_change<'a>(
        &'a self,
        user: UserId,
        old: &'a PasswordHash,
        new: &'a StoredPassword,
        keep: Option<SessionId>,
    ) -> BoxFuture<'a, Result<Option<Vec<SessionId>>, StoreError>>;

    /// Does the batch of [`complete_password_change`](Self::complete_password_change), and gives the result of the commit also if
    /// a row is not readable (STO-3).
    ///
    /// An error means that the store did not confirm a commit. [`Committed`] gives the full rule.
    ///
    /// The default is correct for a store that reads the rows before its commit. A store that
    /// reads the rows after its commit must implement this function.
    fn complete_password_change_committed<'a>(
        &'a self,
        user: UserId,
        old: &'a PasswordHash,
        new: &'a StoredPassword,
        keep: Option<SessionId>,
    ) -> BoxFuture<'a, Result<Committed<Option<Vec<SessionId>>>, StoreError>> {
        Box::pin(async move {
            self.complete_password_change(user, old, new, keep)
                .await
                .map(Committed::readable)
        })
    }

    /// Writes the first password of the user `user`, who has no password, and deletes each
    /// session of the user but `keep` (CRD-6, SES-6). The batch also marks each sign-in
    /// challenge of the user as denied at the time of the password (PWL-1, SES-11). One batch
    /// (STO-3). The known devices stay.
    ///
    /// Gives the identifiers of the deleted sessions. Gives [`StoreError::Constraint`] when
    /// the user has a password or does not exist. Then the batch writes no row.
    fn complete_first_password<'a>(
        &'a self,
        user: UserId,
        password: &'a StoredPassword,
        keep: Option<SessionId>,
    ) -> BoxFuture<'a, Result<Vec<SessionId>, StoreError>>;

    /// Does the batch of [`complete_first_password`](Self::complete_first_password), and gives the result of the commit also if
    /// a row is not readable (STO-3).
    ///
    /// An error means that the store did not confirm a commit. [`Committed`] gives the full rule.
    ///
    /// The default is correct for a store that reads the rows before its commit. A store that
    /// reads the rows after its commit must implement this function.
    fn complete_first_password_committed<'a>(
        &'a self,
        user: UserId,
        password: &'a StoredPassword,
        keep: Option<SessionId>,
    ) -> BoxFuture<'a, Result<Committed<Vec<SessionId>>, StoreError>> {
        Box::pin(async move {
            self.complete_first_password(user, password, keep)
                .await
                .map(Committed::readable)
        })
    }

    /// Makes the challenge `challenge` the only open challenge of its user with its purpose
    /// (CRD-4, CRD-5). One batch (STO-3).
    ///
    /// The batch ends at `challenge.created_at` each earlier challenge of the user with the
    /// same purpose. Then it writes the challenge. The challenge must have a user. Gives
    /// [`StoreError::Constraint`] when the identifier or the secret digest exists or the user
    /// does not exist. Then the batch writes no row.
    fn replace_user_challenge<'a>(
        &'a self,
        challenge: &'a Challenge,
    ) -> BoxFuture<'a, Result<(), StoreError>>;

    /// Makes the challenge `challenge` the only open verification link of its user, as
    /// [`replace_user_challenge`] does, if the link is still necessary (CRD-4, SES-11). One
    /// batch (STO-3).
    ///
    /// The batch writes only if `email` is the address of the user, the address is not
    /// verified, and the user is not deleted (STO-19). The batch examines this after it has the
    /// lock of the user row. Thus a concurrent verification or a concurrent change of the
    /// address comes fully before the batch or fully after it.
    ///
    /// Gives `true` if the batch wrote the challenge. Gives `false` if not, and then no row
    /// changes. Gives [`StoreError::Constraint`] for a challenge with no user.
    ///
    /// [`replace_user_challenge`]: Self::replace_user_challenge
    fn renew_verification_link<'a>(
        &'a self,
        challenge: &'a Challenge,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Writes the pending email change `pending` and its challenges (CRD-6). One batch
    /// (STO-3, STO-12).
    ///
    /// The batch deletes the earlier pending change of the user first. Thus the earlier
    /// links end. Then it writes `verify`, `approve` and the row. Gives
    /// [`StoreError::Constraint`] when a challenge exists, or the user or the session does
    /// not exist. Then the batch writes no row.
    fn create_email_change<'a>(
        &'a self,
        pending: &'a PendingEmailChange,
        verify: &'a Challenge,
        approve: Option<&'a Challenge>,
    ) -> BoxFuture<'a, Result<(), StoreError>>;

    /// Finds the challenge with the secret digest `digest` and the pending email change that
    /// holds it, for a user that is not deleted (CRD-6, STO-19). One statement with a join
    /// (STO-15).
    ///
    /// Gives the row also if it expired or a caller consumed it.
    fn find_email_change<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<(Challenge, PendingEmailChange)>, StoreError>>;

    /// Cancels the pending email change of `user` at `now` (CRD-6). One batch (STO-3).
    ///
    /// The batch deletes the pending change, and it ends each open challenge of its two links.
    /// Thus no link finds the change. With no pending change, the batch deletes no row.
    fn cancel_email_change(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<(), StoreError>>;

    /// Answers the link `challenge` of the pending email change of the user `user` (CRD-6,
    /// SES-6). One batch (STO-3).
    ///
    /// The batch locks the pending change, and claims the challenge at `now`, as
    /// `claim_challenge` does. When the other challenge of the change is also consumed, or
    /// the change has no other challenge, the batch applies the change. It writes the new
    /// address as verified at `now`, deletes the pending change, and deletes each session of
    /// the user but the session of the change. It also ends each open reset link of the
    /// user and each open verification link of the user (CRD-4). It writes the deny mark of
    /// `deny_sign_ins` on each sign-in challenge of the user (SES-11). The known devices
    /// stay.
    ///
    /// Gives [`StoreError::Constraint`] when a different user has the new address. Then the
    /// batch writes no row, and the link stays open.
    fn answer_email_change(
        &self,
        user: UserId,
        challenge: ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<EmailChangeStep, StoreError>>;

    /// Does the batch of [`answer_email_change`](Self::answer_email_change), and gives the result of the commit also if
    /// a row is not readable (STO-3).
    ///
    /// An error means that the store did not confirm a commit. [`Committed`] gives the full rule.
    ///
    /// The default is correct for a store that reads the rows before its commit. A store that
    /// reads the rows after its commit must implement this function.
    fn answer_email_change_committed(
        &self,
        user: UserId,
        challenge: ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Committed<EmailChangeStep>, StoreError>> {
        Box::pin(async move {
            self.answer_email_change(user, challenge, now)
                .await
                .map(Committed::readable)
        })
    }

    /// Ends at `now` each open reset link of the user `user` (CRD-5, SES-11). One statement.
    fn end_reset_links(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<(), StoreError>>;
}
