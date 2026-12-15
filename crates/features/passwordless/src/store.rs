//! The repository trait of the passwordless feature (STO-2, STO-12).
//!
//! The feature holds no SQL. Each store crate implements this trait with its own SQL
//! files. Each method is one statement or one batch (STO-3).

use pqauth_core::challenge::Challenge;
use pqauth_core::ports::{BoxFuture, MaybeSend, MaybeSync};
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::User;
use pqauth_crypto::mac::Tag;
use pqauth_types::{ChallengeId, Email, Timestamp, UserId};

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
}
