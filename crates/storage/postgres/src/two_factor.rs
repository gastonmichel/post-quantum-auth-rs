//! `TwoFactorStore` on Postgres (TFA-3, TFA-4, TFA-8, STO-3, STO-12).

use pqauth_core::ports::BoxFuture;
use pqauth_core::store::StoreError;
use pqauth_crypto::mac::Tag;
use pqauth_crypto::seal::Sealed;
use pqauth_two_factor::store::{
    FactorRemoval, NewRecoveryCode, PasskeyFactorEnabled, StoredTotp, TotpAlgorithm, TotpStatus,
    TwoFactorStore,
};
use pqauth_types::{EnrollmentId, Timestamp, UserId};

use crate::convert::{count, id, optional_time, optional_timestamp, time, timestamp, uuid};
use crate::error::store_error;
use crate::sessions::lock_user_sessions;
use crate::store::PgStore;

impl TwoFactorStore for PgStore {
    fn find_totp(&self, user: UserId) -> BoxFuture<'_, Result<Option<StoredTotp>, StoreError>> {
        Box::pin(async move {
            let row = sqlx::query_file!("sql/two_factor/totp_find.sql", uuid(user)?)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| store_error(&e))?;
            row.map(|row| {
                Ok(StoredTotp {
                    user_id: user,
                    enrollment: id(row.enrollment_id)?,
                    secret: Sealed::from_bytes(&row.secret),
                    algorithm: TotpAlgorithm::from_column(&row.algorithm)
                        .ok_or(StoreError::InvalidRow)?,
                    status: TotpStatus::from_column(&row.status).ok_or(StoreError::InvalidRow)?,
                    last_step: row.last_step.map(step).transpose()?,
                    created_at: timestamp(row.created_at)?,
                    confirmed_at: optional_timestamp(row.confirmed_at)?,
                })
            })
            .transpose()
        })
    }

    fn write_pending_totp<'a>(
        &'a self,
        totp: &'a StoredTotp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            let version = totp.secret.key_version().ok_or(StoreError::InvalidRow)?;
            let result = sqlx::query_file!(
                "sql/two_factor/totp_write_pending.sql",
                uuid(totp.user_id)?,
                uuid(totp.enrollment)?,
                totp.secret.as_bytes(),
                i64::from(version),
                totp.algorithm.as_str(),
                time(totp.created_at)?,
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }

    fn activate_totp<'a>(
        &'a self,
        totp: &'a StoredTotp,
        step: u64,
        now: Timestamp,
        created_after: Timestamp,
        codes: &'a [NewRecoveryCode],
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let user = totp.user_id;
        Box::pin(async move {
            // One batch (TFA-3, TFA-4, STO-3): make the factor active, then replace the
            // recovery codes. Each batch that changes a factor locks the user row first. A
            // factor that is not pending or that expired, and an error, drop the
            // transaction. Then no row changes.
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            lock_user_sessions(&mut *transaction, user).await?;
            let result = sqlx::query_file!(
                "sql/two_factor/totp_activate.sql",
                column_step(step)?,
                time(now)?,
                uuid(user)?,
                time(created_after)?,
                uuid(totp.enrollment)?,
                totp.secret.as_bytes(),
                key_version(totp)?,
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            if result.rows_affected() != 1 {
                return Ok(false);
            }
            write_codes(&mut transaction, user, codes).await?;
            end_skips(&mut transaction, user).await?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(true)
        })
    }

    fn import_totp<'a>(
        &'a self,
        totp: &'a StoredTotp,
        codes: &'a [NewRecoveryCode],
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        let user = totp.user_id;
        Box::pin(async move {
            // One batch (TFA-3, TFA-4, STO-3): find the user, write the active factor, then
            // replace the recovery codes. An active factor and an error drop the
            // transaction. Then no row changes.
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            lock_user(&mut transaction, user).await?;
            lock_user_sessions(&mut *transaction, user).await?;
            let result = sqlx::query_file!(
                "sql/two_factor/totp_import.sql",
                uuid(user)?,
                uuid(totp.enrollment)?,
                totp.secret.as_bytes(),
                key_version(totp)?,
                totp.algorithm.as_str(),
                time(totp.created_at)?,
                optional_time(totp.confirmed_at)?
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            if result.rows_affected() != 1 {
                return Ok(false);
            }
            write_codes(&mut transaction, user, codes).await?;
            end_skips(&mut transaction, user).await?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(true)
        })
    }

    fn accept_totp_step<'a>(
        &'a self,
        totp: &'a StoredTotp,
        step: u64,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            let result = sqlx::query_file!(
                "sql/two_factor/totp_accept_step.sql",
                column_step(step)?,
                uuid(totp.user_id)?,
                uuid(totp.enrollment)?,
                totp.secret.as_bytes(),
                key_version(totp)?,
            )
            .execute(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            Ok(result.rows_affected() == 1)
        })
    }

    fn delete_totp(&self, user: UserId) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            // One batch (TFA-8, STO-3): delete the factor, then the recovery codes. The codes stay
            // while the user has the choice of a passkey (PKY-12).
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            lock_user_sessions(&mut *transaction, user).await?;
            let active = delete_totp_row(&mut transaction, user).await?;
            if !has_choice(&mut transaction, user).await? {
                delete_codes(&mut transaction, user).await?;
            }
            if active {
                end_skips(&mut transaction, user).await?;
            }
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(active)
        })
    }

    fn delete_enrollment(
        &self,
        user: UserId,
        enrollment: EnrollmentId,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            // One batch (TFA-8, STO-3): delete the factor of the enrollment, then the recovery
            // codes. A different enrollment drops the transaction. Then no row changes.
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            lock_user_sessions(&mut *transaction, user).await?;
            let result = sqlx::query_file!(
                "sql/two_factor/totp_delete_enrollment.sql",
                uuid(user)?,
                uuid(enrollment)?
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            if result.rows_affected() != 1 {
                return Ok(false);
            }
            // PKY-12: the codes stay while the user has the choice of a passkey.
            if !has_choice(&mut transaction, user).await? {
                delete_codes(&mut transaction, user).await?;
            }
            end_skips(&mut transaction, user).await?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(true)
        })
    }

    fn remove_factors(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            // One batch (TFA-4, STO-3): find the user, delete the factors, then end the
            // sign-ins and the skips. An error drops the transaction.
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            lock_user(&mut transaction, user).await?;
            lock_user_sessions(&mut *transaction, user).await?;
            let active = delete_totp_row(&mut transaction, user).await?;
            delete_codes(&mut transaction, user).await?;
            // PKY-12: the removal also deletes the choice of a passkey.
            let choice = delete_choice(&mut transaction, user).await?;
            if active || choice {
                sqlx::query_file!("sql/two_factor/sign_ins_deny.sql", uuid(user)?, time(now)?)
                    .execute(&mut *transaction)
                    .await
                    .map_err(|e| store_error(&e))?;
                end_skips(&mut transaction, user).await?;
            }
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(active || choice)
        })
    }

    fn replace_recovery_codes<'a>(
        &'a self,
        user: UserId,
        codes: &'a [NewRecoveryCode],
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            // One batch (TFA-4, STO-3). The batch locks the user row, and then the row of the
            // active factor. Thus two batches of one user run one after the other, and one
            // set stays.
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            lock_user_sessions(&mut *transaction, user).await?;
            let active =
                sqlx::query_file_scalar!("sql/two_factor/totp_active_lock.sql", uuid(user)?)
                    .fetch_optional(&mut *transaction)
                    .await
                    .map_err(|e| store_error(&e))?;
            // PKY-12: the choice of a passkey also keeps the recovery codes.
            if active.is_none() && !has_choice(&mut transaction, user).await? {
                return Ok(false);
            }
            write_codes(&mut transaction, user, codes).await?;
            end_skips(&mut transaction, user).await?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(true)
        })
    }

    fn use_recovery_code<'a>(
        &'a self,
        user: UserId,
        mac: &'a Tag,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Option<u32>, StoreError>> {
        Box::pin(async move {
            // One batch (TFA-4, STO-3): use the code, then count the codes that remain.
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            let result = sqlx::query_file!(
                "sql/two_factor/recovery_code_use.sql",
                time(now)?,
                uuid(user)?,
                i64::from(mac.version()),
                mac.as_bytes().as_slice(),
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            if result.rows_affected() != 1 {
                return Ok(None);
            }
            let remaining = count_codes(&mut *transaction, user).await?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(Some(remaining))
        })
    }

    fn has_passkey_factor(&self, user: UserId) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            let found =
                sqlx::query_file_scalar!("sql/two_factor/passkey_factor_find.sql", uuid(user)?)
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(|e| store_error(&e))?;
            Ok(found.is_some())
        })
    }

    fn enable_passkey_factor<'a>(
        &'a self,
        user: UserId,
        now: Timestamp,
        codes: &'a [NewRecoveryCode],
    ) -> BoxFuture<'a, Result<PasskeyFactorEnabled, StoreError>> {
        Box::pin(async move {
            // One batch (PKY-12, TFA-4, STO-3): find the user, write the choice, then replace the
            // recovery codes of a user with no active TOTP factor. A choice that exists and an
            // error drop the transaction. Then no row changes.
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            lock_user(&mut transaction, user).await?;
            lock_user_sessions(&mut *transaction, user).await?;
            let result = sqlx::query_file!(
                "sql/two_factor/passkey_factor_create.sql",
                uuid(user)?,
                time(now)?
            )
            .execute(&mut *transaction)
            .await
            .map_err(|e| store_error(&e))?;
            if result.rows_affected() != 1 {
                return Ok(PasskeyFactorEnabled::AlreadyOn);
            }
            let kept = totp_active(&mut transaction, user).await?;
            if !kept {
                write_codes(&mut transaction, user, codes).await?;
            }
            end_skips(&mut transaction, user).await?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(if kept {
                PasskeyFactorEnabled::WithKeptCodes
            } else {
                PasskeyFactorEnabled::WithNewCodes
            })
        })
    }

    fn disable_passkey_factor(&self, user: UserId) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            // One batch (PKY-12, TFA-4, STO-3): delete the choice, then the recovery codes of a
            // user with no active TOTP factor. No choice drops the transaction.
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            if !lock_user_sessions(&mut *transaction, user).await? {
                return Ok(false);
            }
            if !delete_choice(&mut transaction, user).await? {
                return Ok(false);
            }
            if !totp_active(&mut transaction, user).await? {
                delete_codes(&mut transaction, user).await?;
            }
            end_skips(&mut transaction, user).await?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(true)
        })
    }

    fn delete_totp_if_passkey_factor(
        &self,
        user: UserId,
    ) -> BoxFuture<'_, Result<FactorRemoval, StoreError>> {
        Box::pin(async move {
            // One batch (PKY-12, TFA-8, STO-3). The batch examines the two conditions after the
            // lock of the user row. Thus a removal of the choice at the same time waits, and then
            // it sees the deletion. No factor and no choice drop the transaction. The codes stay.
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            if !lock_user_sessions(&mut *transaction, user).await?
                || !totp_active(&mut transaction, user).await?
            {
                return Ok(FactorRemoval::NotFound);
            }
            if !has_choice(&mut transaction, user).await? {
                return Ok(FactorRemoval::LastFactor);
            }
            delete_totp_row(&mut transaction, user).await?;
            end_skips(&mut transaction, user).await?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(FactorRemoval::Removed)
        })
    }

    fn disable_passkey_factor_if_totp(
        &self,
        user: UserId,
    ) -> BoxFuture<'_, Result<FactorRemoval, StoreError>> {
        Box::pin(async move {
            // One batch (PKY-12, TFA-8, STO-3), as `delete_totp_if_passkey_factor`. No choice and
            // no active TOTP factor drop the transaction. The codes stay.
            let mut transaction = self.pool.begin().await.map_err(|e| store_error(&e))?;
            if !lock_user_sessions(&mut *transaction, user).await?
                || !has_choice(&mut transaction, user).await?
            {
                return Ok(FactorRemoval::NotFound);
            }
            if !totp_active(&mut transaction, user).await? {
                return Ok(FactorRemoval::LastFactor);
            }
            delete_choice(&mut transaction, user).await?;
            end_skips(&mut transaction, user).await?;
            transaction.commit().await.map_err(|e| store_error(&e))?;
            Ok(FactorRemoval::Removed)
        })
    }

    fn count_recovery_codes(&self, user: UserId) -> BoxFuture<'_, Result<u32, StoreError>> {
        Box::pin(async move { count_codes(&self.pool, user).await })
    }

    fn count_totp_with_key_version(&self, version: u32) -> BoxFuture<'_, Result<u64, StoreError>> {
        Box::pin(async move {
            let rows = sqlx::query_file_scalar!(
                "sql/two_factor/totp_count_key_version.sql",
                i64::from(version)
            )
            .fetch_one(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            u64::try_from(rows).map_err(|_| StoreError::InvalidRow)
        })
    }

    fn count_recovery_codes_with_key_version(
        &self,
        version: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        Box::pin(async move {
            let rows = sqlx::query_file_scalar!(
                "sql/two_factor/recovery_codes_count_key_version.sql",
                i64::from(version)
            )
            .fetch_one(&self.pool)
            .await
            .map_err(|e| store_error(&e))?;
            u64::try_from(rows).map_err(|_| StoreError::InvalidRow)
        })
    }
}

/// Deletes the recovery codes of `user`, then writes `codes` (TFA-4).
async fn write_codes(
    transaction: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    user: UserId,
    codes: &[NewRecoveryCode],
) -> Result<(), StoreError> {
    delete_codes(transaction, user).await?;
    let mut ids = Vec::with_capacity(codes.len());
    let mut versions = Vec::with_capacity(codes.len());
    let mut macs = Vec::with_capacity(codes.len());
    let mut times = Vec::with_capacity(codes.len());
    for code in codes {
        ids.push(uuid(code.id)?);
        versions.push(i64::from(code.mac.version()));
        macs.push(code.mac.as_bytes().to_vec());
        times.push(time(code.created_at)?);
    }
    sqlx::query_file!(
        "sql/two_factor/recovery_codes_create.sql",
        uuid(user)?,
        &ids,
        &versions,
        &macs,
        &times,
    )
    .execute(&mut **transaction)
    .await
    .map_err(|e| store_error(&e))?;
    Ok(())
}

/// Clears the skips of `user`, and refuses the skip of each sign-in that started (TFA-5).
/// The batch of each change of a factor calls it last. Each statement runs after the
/// write of the factor. Thus it sees each sign-in that the old factor completed.
async fn end_skips(
    transaction: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    user: UserId,
) -> Result<(), StoreError> {
    sqlx::query_file!("sql/two_factor/sign_ins_refuse_skip.sql", uuid(user)?)
        .execute(&mut **transaction)
        .await
        .map_err(|e| store_error(&e))?;
    sqlx::query_file!("sql/two_factor/device_skips_clear.sql", uuid(user)?)
        .execute(&mut **transaction)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(())
}

/// Locks the user `user` at the start of a batch (STO-19). Gives [`StoreError::Deleted`] for
/// an unknown user and for a deleted user.
async fn lock_user(
    transaction: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    user: UserId,
) -> Result<(), StoreError> {
    sqlx::query_file_scalar!("sql/two_factor/user_lock.sql", uuid(user)?)
        .fetch_optional(&mut **transaction)
        .await
        .map_err(|e| store_error(&e))?
        .map(|_| ())
        .ok_or(StoreError::Deleted)
}

/// Deletes the TOTP factor of `user` (TFA-4, TFA-8). Gives `true` if the factor was active.
async fn delete_totp_row(
    transaction: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    user: UserId,
) -> Result<bool, StoreError> {
    let status = sqlx::query_file_scalar!("sql/two_factor/totp_delete.sql", uuid(user)?)
        .fetch_optional(&mut **transaction)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(status.as_deref() == Some(TotpStatus::Active.as_str()))
}

/// Deletes the choice of `user` to use a passkey as a second factor (PKY-12). Gives `true` if
/// the user had the choice.
async fn delete_choice(
    transaction: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    user: UserId,
) -> Result<bool, StoreError> {
    let result = sqlx::query_file!("sql/two_factor/passkey_factor_delete.sql", uuid(user)?)
        .execute(&mut **transaction)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(result.rows_affected() == 1)
}

/// Gives `true` if `user` has the choice of a passkey, in a batch that locked the user (PKY-12).
async fn has_choice(
    transaction: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    user: UserId,
) -> Result<bool, StoreError> {
    let found = sqlx::query_file_scalar!("sql/two_factor/passkey_factor_exists.sql", uuid(user)?)
        .fetch_optional(&mut **transaction)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(found.is_some())
}

/// Gives `true` if `user` has an active TOTP factor, in a batch that locked the user (PKY-12).
async fn totp_active(
    transaction: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    user: UserId,
) -> Result<bool, StoreError> {
    let found = sqlx::query_file_scalar!("sql/two_factor/totp_active_find.sql", uuid(user)?)
        .fetch_optional(&mut **transaction)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(found.is_some())
}

async fn delete_codes(
    transaction: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    user: UserId,
) -> Result<(), StoreError> {
    sqlx::query_file!("sql/two_factor/recovery_codes_delete.sql", uuid(user)?)
        .execute(&mut **transaction)
        .await
        .map_err(|e| store_error(&e))?;
    Ok(())
}

async fn count_codes<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    user: UserId,
) -> Result<u32, StoreError> {
    let codes = sqlx::query_file_scalar!("sql/two_factor/recovery_codes_count.sql", uuid(user)?)
        .fetch_one(executor)
        .await
        .map_err(|e| store_error(&e))?;
    count(codes)
}

/// Gives the column value of the key version of the sealed secret of `totp` (CRY-3).
fn key_version(totp: &StoredTotp) -> Result<i64, StoreError> {
    let version = totp.secret.key_version().ok_or(StoreError::InvalidRow)?;
    Ok(i64::from(version))
}

/// Gives the column value of a time step.
fn column_step(step: u64) -> Result<i64, StoreError> {
    i64::try_from(step).map_err(|_| StoreError::InvalidRow)
}

/// Gives the time step of a column value.
fn step(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| StoreError::InvalidRow)
}

/// Counts the TOTP rows of `user` for the plan of a purge (STO-2, STO-19).
pub(crate) async fn count_purge_totp(store: &PgStore, user: UserId) -> Result<i64, StoreError> {
    sqlx::query_file_scalar!("sql/two_factor/totp_count_purge.sql", uuid(user)?)
        .fetch_one(&store.pool)
        .await
        .map_err(|e| store_error(&e))
}

/// Counts the rows of the choice of a passkey of `user` for the plan of a purge (PKY-12, STO-2,
/// STO-19).
pub(crate) async fn count_purge_passkey_factors(
    store: &PgStore,
    user: UserId,
) -> Result<i64, StoreError> {
    sqlx::query_file_scalar!(
        "sql/two_factor/passkey_factors_count_purge.sql",
        uuid(user)?
    )
    .fetch_one(&store.pool)
    .await
    .map_err(|e| store_error(&e))
}

/// Counts the recovery code rows of `user` for the plan of a purge (STO-2, STO-19).
pub(crate) async fn count_purge_recovery_codes(
    store: &PgStore,
    user: UserId,
) -> Result<i64, StoreError> {
    sqlx::query_file_scalar!("sql/two_factor/recovery_codes_count_purge.sql", uuid(user)?)
        .fetch_one(&store.pool)
        .await
        .map_err(|e| store_error(&e))
}
