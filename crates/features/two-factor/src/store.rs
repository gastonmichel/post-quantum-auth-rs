//! The repository trait of the two-factor feature (STO-2, STO-12).
//!
//! The feature holds no SQL. Each store crate implements this trait with its own SQL
//! files. Each method is one statement or one batch (STO-3).

use core::fmt;

use pqauth_core::ports::{BoxFuture, MaybeSend, MaybeSync};
use pqauth_core::store::{Committed, StoreError};
use pqauth_crypto::mac::Tag;
use pqauth_crypto::seal::Sealed;
use pqauth_types::{EnrollmentId, RecoveryCodeId, Timestamp, UserId};

/// The state of a TOTP factor (TFA-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TotpStatus {
    /// The user started the enrollment. The server never uses this factor at sign-in.
    Pending,
    /// The user confirmed the factor with a valid code.
    Active,
}

impl TotpStatus {
    /// Gives the value of the `status` column.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
        }
    }

    /// Gives the status of the value `text` of the `status` column.
    #[must_use]
    pub fn from_column(text: &str) -> Option<Self> {
        match text {
            "pending" => Some(Self::Pending),
            "active" => Some(Self::Active),
            _ => None,
        }
    }
}

/// The hash of a TOTP secret (TFA-2). pqauth has only HMAC-SHA-256.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TotpAlgorithm {
    /// HMAC-SHA-256.
    Sha256,
}

impl TotpAlgorithm {
    /// Gives the value of the `algorithm` column.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
        }
    }

    /// Gives the algorithm of the value `text` of the `algorithm` column.
    #[must_use]
    pub fn from_column(text: &str) -> Option<Self> {
        (text == "sha256").then_some(Self::Sha256)
    }
}

/// The TOTP factor of a user (the table `pqauth_totp`).
#[derive(Clone, PartialEq, Eq)]
pub struct StoredTotp {
    /// The user.
    pub user_id: UserId,
    /// The identifier of the enrollment. Each enrollment has a new identifier (TFA-3).
    pub enrollment: EnrollmentId,
    /// The secret, sealed under `seal/totp-seed` with the user as the row (CRY-6). The
    /// column `sealed_key_version` holds the key version of the envelope.
    pub secret: Sealed,
    /// The hash of the secret (TFA-2).
    pub algorithm: TotpAlgorithm,
    /// The state of the factor.
    pub status: TotpStatus,
    /// The last time step that the server accepted, if one (TFA-3).
    pub last_step: Option<u64>,
    /// The time of the enrollment.
    pub created_at: Timestamp,
    /// The time of the confirmation, for an active factor.
    pub confirmed_at: Option<Timestamp>,
}

impl fmt::Debug for StoredTotp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredTotp")
            .field("user_id", &self.user_id)
            .field("enrollment", &self.enrollment)
            .field("secret", &"[REDACTED]")
            .field("algorithm", &self.algorithm)
            .field("status", &self.status)
            .field("last_step", &self.last_step)
            .field("created_at", &self.created_at)
            .field("confirmed_at", &self.confirmed_at)
            .finish()
    }
}

/// A new recovery code row (the table `pqauth_recovery_codes`). The row holds the keyed MAC
/// of the code, never the code (TFA-4, CRY-3).
#[derive(Debug, Clone, Copy)]
pub struct NewRecoveryCode {
    /// The identifier of the row.
    pub id: RecoveryCodeId,
    /// The MAC of the code under `mac/recovery-code`, and its key version.
    pub mac: Tag,
    /// The time of creation.
    pub created_at: Timestamp,
}

/// The result of [`TwoFactorStore::enable_passkey_factor`] (PKY-12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PasskeyFactorEnabled {
    /// The store wrote the choice and replaced the recovery codes of the user.
    WithNewCodes,
    /// The store wrote the choice. The user has an active TOTP factor, thus the recovery codes
    /// of the user stay.
    WithKeptCodes,
    /// The choice was on. The store wrote nothing.
    AlreadyOn,
}

/// The result of a removal of a second factor that must not be the last one (PKY-12, TFA-8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FactorRemoval {
    /// The store removed the factor.
    Removed,
    /// The user does not have the factor. The store wrote nothing.
    NotFound,
    /// The factor is the last second factor of the user. The store wrote nothing.
    LastFactor,
}

/// The repository trait of the two-factor feature (STO-2).
///
/// Each batch that changes a factor also ends the skips of the user (TFA-5). The last steps
/// of the batch clear the "skip second factor until" time of each known device, and refuse
/// the skip of each second-factor sign-in that started before the change.
pub trait TwoFactorStore: MaybeSend + MaybeSync {
    /// Finds the TOTP factor of the user `user`. One statement. Gives `None` for a user with
    /// no factor and for a deleted user (STO-19).
    fn find_totp(&self, user: UserId) -> BoxFuture<'_, Result<Option<StoredTotp>, StoreError>>;

    /// Writes the pending factor `totp` (TFA-3). One statement.
    ///
    /// The statement replaces a pending factor of the user. It writes nothing when the user
    /// has an active factor, and then gives `false`. Gives [`StoreError::Constraint`] when
    /// the user does not exist.
    fn write_pending_totp<'a>(
        &'a self,
        totp: &'a StoredTotp,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Makes the pending factor `totp` active, and replaces the recovery codes of its user
    /// with `codes` (TFA-3, TFA-4). One batch (STO-3).
    ///
    /// The batch changes the factor only if it is pending, it is still the enrollment
    /// `totp.enrollment`, and its `created_at` is after `created_after`. It writes the
    /// secret of `totp` and its key version (CRY-3). It writes `now` as `confirmed_at` and `step` as `last_step`. Then it
    /// deletes the recovery codes of the user and writes `codes`. Gives `false`, and writes
    /// nothing, when the factor is not pending, is a different enrollment or expired. Gives
    /// [`StoreError::Constraint`], and writes nothing, for a duplicate code.
    fn activate_totp<'a>(
        &'a self,
        totp: &'a StoredTotp,
        step: u64,
        now: Timestamp,
        created_after: Timestamp,
        codes: &'a [NewRecoveryCode],
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Writes the active factor `totp` of an import, and the recovery codes `codes` (TFA-3,
    /// TFA-4). One batch (STO-3).
    ///
    /// The batch locks the user first. It replaces a pending factor and the recovery codes of
    /// the user. Gives `false`, and writes nothing, when the user has an active factor.
    /// Gives [`StoreError::Deleted`], and writes nothing, for an unknown user and for a
    /// deleted user (STO-19). Gives [`StoreError::Constraint`], and writes nothing, for a
    /// duplicate code.
    fn import_totp<'a>(
        &'a self,
        totp: &'a StoredTotp,
        codes: &'a [NewRecoveryCode],
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Records `step` as the last accepted step of the active factor `totp` (TFA-3). One
    /// conditional update.
    ///
    /// The update changes the row only if the factor is active, it is still the enrollment
    /// `totp.enrollment`, the user is not deleted, and the stored step is lower than `step`.
    /// Thus the server never accepts a step two times. It also writes the secret of `totp` and
    /// its key version, but it keeps a stored secret under a newer key version (CRY-3). Gives
    /// `true` for exactly one caller.
    fn accept_totp_step<'a>(
        &'a self,
        totp: &'a StoredTotp,
        step: u64,
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Deletes the TOTP factor of the user `user` and each recovery code of the user (TFA-8).
    /// One batch (STO-3). Gives `true` if the batch deleted an active factor.
    ///
    /// If the user has the choice of [`enable_passkey_factor`](Self::enable_passkey_factor),
    /// the recovery codes stay (PKY-12).
    fn delete_totp(&self, user: UserId) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Does the batch of [`delete_totp`](Self::delete_totp), and gives the result of the commit also if
    /// the status of the deleted factor is not readable (STO-3). The value is then `true`, because
    /// the factor was possibly active.
    ///
    /// An error means that the store did not confirm a commit. [`Committed`] gives the full rule.
    ///
    /// The default is correct for a store that reads the rows before its commit. A store that
    /// reads the rows after its commit must implement this function.
    fn delete_totp_committed(
        &self,
        user: UserId,
    ) -> BoxFuture<'_, Result<Committed<bool>, StoreError>> {
        Box::pin(async move { self.delete_totp(user).await.map(Committed::readable) })
    }

    /// Deletes the active TOTP factor of the user `user` and each recovery code of the user, but
    /// only if the factor is the enrollment `enrollment` (TFA-8). One batch (STO-3).
    ///
    /// Gives `true` if the batch deleted the factor. Gives `false`, and changes no row, for a
    /// different enrollment, for a pending factor and for no factor. If the user has the choice
    /// of [`enable_passkey_factor`](Self::enable_passkey_factor), the recovery codes stay
    /// (PKY-12).
    fn delete_enrollment(
        &self,
        user: UserId,
        enrollment: EnrollmentId,
    ) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Removes the second factors of the user `user` for the application (TFA-4): the TOTP
    /// factor, the choice of the passkey as a second factor (PKY-12) and each recovery code.
    /// One batch (STO-3).
    ///
    /// The batch locks the user first. If it deleted an active factor or the choice, it also
    /// writes the deny mark on each second-factor sign-in of the user at `now`, also on a
    /// sign-in that is in progress (SES-11). Gives `true` if the batch deleted an active factor
    /// or the choice. Gives
    /// [`StoreError::Deleted`], and writes nothing, for an unknown user and for a deleted
    /// user (STO-19).
    fn remove_factors(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Does the batch of [`remove_factors`](Self::remove_factors), and gives the result of the commit also if
    /// the status of the deleted factor is not readable (STO-3). The value is then `true`, because
    /// the factor was possibly active.
    ///
    /// An error means that the store did not confirm a commit. [`Committed`] gives the full rule.
    ///
    /// The default is correct for a store that reads the rows before its commit. A store that
    /// reads the rows after its commit must implement this function.
    fn remove_factors_committed(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<Committed<bool>, StoreError>> {
        Box::pin(async move {
            self.remove_factors(user, now)
                .await
                .map(Committed::readable)
        })
    }

    /// Replaces the recovery codes of the user `user` with `codes` (TFA-4). One batch (STO-3).
    ///
    /// The batch locks the active factor of the user first. Thus two batches of one user run
    /// one after the other, and one set stays. Gives `false`, and writes nothing, when the user
    /// has no active factor and not the choice of
    /// [`enable_passkey_factor`](Self::enable_passkey_factor) (PKY-12). Gives
    /// [`StoreError::Constraint`], and writes nothing, for a duplicate code.
    fn replace_recovery_codes<'a>(
        &'a self,
        user: UserId,
        codes: &'a [NewRecoveryCode],
    ) -> BoxFuture<'a, Result<bool, StoreError>>;

    /// Uses the recovery code of the user `user` with the MAC `mac` at `now` (TFA-4). One
    /// batch (STO-3).
    ///
    /// The batch sets `used_at` only if the code is not used and the user is not deleted.
    /// Thus two requests at the same time cannot both use one code. Gives the count of the
    /// codes that remain unused, or `None` when the batch used no code.
    fn use_recovery_code<'a>(
        &'a self,
        user: UserId,
        mac: &'a Tag,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Option<u32>, StoreError>>;

    /// Gives `true` if the user `user` turned on the passkey as a second factor (PKY-12). One
    /// statement. Gives `false` for a deleted user (STO-19).
    fn has_passkey_factor(&self, user: UserId) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Writes the choice of the user `user` to use a passkey as a second factor at `now`
    /// (PKY-12). One batch (STO-3).
    ///
    /// The batch locks the user first. If the user has no active TOTP factor, the batch
    /// replaces the recovery codes of the user with `codes`. Else the recovery codes stay. The
    /// batch ends the skips of the user (TFA-5). Gives [`PasskeyFactorEnabled::AlreadyOn`], and
    /// writes nothing, when the choice is on. Gives [`StoreError::Deleted`], and writes nothing,
    /// for an unknown user and for a deleted user (STO-19). Gives [`StoreError::Constraint`],
    /// and writes nothing, for a duplicate code.
    fn enable_passkey_factor<'a>(
        &'a self,
        user: UserId,
        now: Timestamp,
        codes: &'a [NewRecoveryCode],
    ) -> BoxFuture<'a, Result<PasskeyFactorEnabled, StoreError>>;

    /// Deletes the choice of the user `user` to use a passkey as a second factor (PKY-12). One
    /// batch (STO-3).
    ///
    /// If the user has no active TOTP factor, the batch also deletes each recovery code of the
    /// user. The batch ends the skips of the user (TFA-5). Gives `false`, and changes no row,
    /// when the choice is off. The passkeys stay.
    fn disable_passkey_factor(&self, user: UserId) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Deletes the active TOTP factor of the user `user`, but only if the user has the choice of
    /// [`enable_passkey_factor`](Self::enable_passkey_factor) (PKY-12, TFA-8). One batch (STO-3).
    ///
    /// The batch examines the two conditions after the lock of the user. Thus of two removals at
    /// the same time, the second one sees the result of the first one. The recovery codes stay.
    /// The batch ends the skips of the user (TFA-5). Gives [`FactorRemoval::NotFound`], and
    /// writes nothing, with no active factor and for a deleted user (STO-19). Gives
    /// [`FactorRemoval::LastFactor`], and writes nothing, when the choice is off.
    fn delete_totp_if_passkey_factor(
        &self,
        user: UserId,
    ) -> BoxFuture<'_, Result<FactorRemoval, StoreError>>;

    /// Deletes the choice of the user `user` to use a passkey as a second factor, but only if the
    /// user has an active TOTP factor (PKY-12, TFA-8). One batch (STO-3).
    ///
    /// The batch examines the two conditions after the lock of the user, as
    /// [`delete_totp_if_passkey_factor`](Self::delete_totp_if_passkey_factor) does. The recovery
    /// codes stay. The batch ends the skips of the user (TFA-5). Gives
    /// [`FactorRemoval::NotFound`], and writes nothing, when the choice is off and for a deleted
    /// user (STO-19). Gives [`FactorRemoval::LastFactor`], and writes nothing, with no active
    /// TOTP factor.
    fn disable_passkey_factor_if_totp(
        &self,
        user: UserId,
    ) -> BoxFuture<'_, Result<FactorRemoval, StoreError>>;

    /// Gives the count of the unused recovery codes of the user `user`. One statement.
    /// Gives 0 for a deleted user (STO-19).
    fn count_recovery_codes(&self, user: UserId) -> BoxFuture<'_, Result<u32, StoreError>>;

    /// Counts the TOTP rows whose secret is sealed under the root key `version` (CRY-3,
    /// PLT-3). One statement. A pending row counts. The row of a deleted user counts,
    /// because it uses the version until the purge (STO-19).
    fn count_totp_with_key_version(&self, version: u32) -> BoxFuture<'_, Result<u64, StoreError>>;

    /// Counts the unused recovery codes with a MAC under the root key `version` (CRY-3,
    /// PLT-3, TFA-4). One statement. A used code does not count, because the server never
    /// examines its MAC again. The code of a deleted user counts until the purge (STO-19).
    fn count_recovery_codes_with_key_version(
        &self,
        version: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>>;
}
