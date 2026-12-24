//! The lists of `TwoFactorStore` for SQLite and D1 (TFA-3, TFA-4, TFA-8, STO-3, STO-12, STO-18).
//!
//! The macro [`two_factor_store!`](crate::two_factor_store) makes the implementation of the trait
//! for a store that runs lists.

use pqauth_core::store::{Committed, StoreError};
use pqauth_crypto::mac::Tag;
use pqauth_crypto::seal::Sealed;
#[doc(hidden)]
pub use pqauth_two_factor::store as types;
use pqauth_two_factor::store::{
    FactorRemoval, NewRecoveryCode, PasskeyFactorEnabled, StoredTotp, TotpAlgorithm, TotpStatus,
};
use pqauth_types::{EnrollmentId, Timestamp, UserId};

use crate::convert::{count, id, optional_micros, optional_timestamp, text, timestamp};
use crate::list::{List, ListStore, Query, Results, Rows, Statement, row, statement};

row! { TotpRow {
    enrollment_id: String,
    secret: Vec<u8>,
    algorithm: String,
    status: String,
    last_step: Option<i64>,
    created_at: i64,
    confirmed_at: Option<i64>,
} }
row! { StatusRow { status: String } }
row! { CodesRow { codes: i64 } }
row! { TotpCountRow { totp: i64 } }
row! { ChoiceRow { on: i64 } }
row! { ActiveRow { active: i64 } }

pub async fn find_totp(
    store: &impl ListStore,
    user: UserId,
) -> Result<Option<StoredTotp>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!("sql/two_factor/totp_find.sql" => TotpRow, text(user)));
    list.run(store, |mut results| {
        let row = results.first(&rows)?;
        row.map(|row| {
            Ok(StoredTotp {
                user_id: user,
                enrollment: id(&row.enrollment_id)?,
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
    .await
}

pub async fn write_pending_totp(
    store: &impl ListStore,
    totp: &StoredTotp,
) -> Result<bool, StoreError> {
    let mut list = List::default();
    list.write_one(
        statement!(
            "sql/two_factor/totp_write_pending.sql",
            text(totp.user_id),
            text(totp.enrollment),
            totp.secret.as_bytes(),
            key_version(totp)?,
            totp.algorithm.as_str(),
            totp.created_at.unix_micros(),
        ),
        Ok(false),
    );
    list.run(store, |_| Ok(true)).await
}

pub async fn activate_totp(
    store: &impl ListStore,
    totp: &StoredTotp,
    step: u64,
    now: Timestamp,
    created_after: Timestamp,
    codes: &[NewRecoveryCode],
) -> Result<bool, StoreError> {
    // Make the factor active, then replace the recovery codes (TFA-3, TFA-4). The guard is
    // false for a factor that is not pending or that expired.
    let mut list = List::default();
    list.write_one(
        statement!(
            "sql/two_factor/totp_activate.sql",
            column_step(step)?,
            now.unix_micros(),
            totp.secret.as_bytes(),
            key_version(totp)?,
            text(totp.user_id),
            created_after.unix_micros(),
            text(totp.enrollment),
        ),
        Ok(false),
    );
    write_codes(&mut list, totp.user_id, codes);
    end_skips(&mut list, totp.user_id);
    list.run(store, |_| Ok(true)).await
}

pub async fn import_totp(
    store: &impl ListStore,
    totp: &StoredTotp,
    codes: &[NewRecoveryCode],
) -> Result<bool, StoreError> {
    // Find the user, write the active factor, then replace the recovery codes (TFA-3, TFA-4).
    // The second guard is false for a user with an active factor.
    let mut list = List::default();
    find_user(&mut list, totp.user_id);
    list.write_one(
        statement!(
            "sql/two_factor/totp_import.sql",
            text(totp.user_id),
            text(totp.enrollment),
            totp.secret.as_bytes(),
            key_version(totp)?,
            totp.algorithm.as_str(),
            totp.created_at.unix_micros(),
            optional_micros(totp.confirmed_at),
        ),
        Ok(false),
    );
    write_codes(&mut list, totp.user_id, codes);
    end_skips(&mut list, totp.user_id);
    list.run(store, |_| Ok(true)).await
}

pub async fn accept_totp_step(
    store: &impl ListStore,
    totp: &StoredTotp,
    step: u64,
) -> Result<bool, StoreError> {
    let step = column_step(step)?;
    let version = key_version(totp)?;
    let mut list = List::default();
    list.write_one(
        statement!(
            "sql/two_factor/totp_accept_step.sql",
            step,
            version,
            totp.secret.as_bytes(),
            version,
            text(totp.user_id),
            text(totp.enrollment),
            step,
        ),
        Ok(false),
    );
    list.run(store, |_| Ok(true)).await
}

pub async fn delete_totp(store: &impl ListStore, user: UserId) -> Result<bool, StoreError> {
    delete_totp_committed(store, user).await?.into_result()
}

pub async fn delete_totp_committed(
    store: &impl ListStore,
    user: UserId,
) -> Result<Committed<bool>, StoreError> {
    // The statements of `end_skips` change rows only while the factor is not pending. Thus they
    // are before the deletion (TFA-5, TFA-8).
    let mut list = List::default();
    end_skips(&mut list, user);
    let status = list.read(delete_factor(user));
    // PKY-12: the codes stay while the user has the choice of a passkey.
    delete_codes_without_choice(&mut list, user);
    list.run_committed(store, |results| deleted_active(results, &status))
        .await
}

pub async fn delete_enrollment(
    store: &impl ListStore,
    user: UserId,
    enrollment: EnrollmentId,
) -> Result<bool, StoreError> {
    // As `delete_totp`, but the guard is false for a different enrollment (TFA-8).
    let mut list = List::default();
    end_skips(&mut list, user);
    list.write_one(
        statement!(
            "sql/two_factor/totp_delete_enrollment.sql",
            text(user),
            text(enrollment)
        ),
        Ok(false),
    );
    delete_codes_without_choice(&mut list, user);
    list.run(store, |_| Ok(true)).await
}

pub async fn remove_factors(
    store: &impl ListStore,
    user: UserId,
    now: Timestamp,
) -> Result<bool, StoreError> {
    let written = remove_factors_committed(store, user, now);
    written.await?.into_result()
}

pub async fn remove_factors_committed(
    store: &impl ListStore,
    user: UserId,
    now: Timestamp,
) -> Result<Committed<bool>, StoreError> {
    // Find the user, end the sign-ins and the skips while the factor is active, then delete the
    // factors (TFA-4).
    let mut list = List::default();
    find_user(&mut list, user);
    list.write(statement!(
        "sql/two_factor/sign_ins_deny.sql",
        now.unix_micros(),
        text(user),
        now.unix_micros()
    ));
    end_skips(&mut list, user);
    let status = list.read(delete_factor(user));
    delete_codes(&mut list, user);
    // PKY-12: the removal also deletes the choice of a passkey.
    let choice = list.read(statement!(
        "sql/two_factor/passkey_factors_delete.sql" => ChoiceRow,
        text(user)
    ));
    list.run_committed(store, |results| {
        let active = deleted_active(results, &status);
        results.readable(&choice).iter().any(|row| row.on == 1) || active
    })
    .await
}

pub async fn replace_recovery_codes(
    store: &impl ListStore,
    user: UserId,
    codes: &[NewRecoveryCode],
) -> Result<bool, StoreError> {
    // Two lists of one user run one after the other, and one set stays (TFA-4).
    let mut list = List::default();
    list.must_exist(
        statement!("sql/two_factor/totp_active_find.sql" => exists, text(user), text(user)),
        Ok(false),
    );
    write_codes(&mut list, user, codes);
    end_skips(&mut list, user);
    list.run(store, |_| Ok(true)).await
}

pub async fn use_recovery_code(
    store: &impl ListStore,
    user: UserId,
    mac: &Tag,
    now: Timestamp,
) -> Result<Option<u32>, StoreError> {
    // Use the code, then count the codes that remain (TFA-4).
    let mut list = List::default();
    list.write_one(
        statement!(
            "sql/two_factor/recovery_code_use.sql",
            now.unix_micros(),
            text(user),
            i64::from(mac.version()),
            mac.as_bytes().as_slice(),
        ),
        Ok(None),
    );
    let remaining = list.read(codes_of(user));
    list.run(store, |mut results| {
        let row = results.first(&remaining)?.ok_or(StoreError::InvalidRow)?;
        count(row.codes).map(Some)
    })
    .await
}

pub async fn has_passkey_factor(store: &impl ListStore, user: UserId) -> Result<bool, StoreError> {
    let mut list = List::default();
    let rows =
        list.read(statement!("sql/two_factor/passkey_factor_find.sql" => ChoiceRow, text(user)));
    list.run(store, |mut results| {
        Ok(results.first(&rows)?.is_some_and(|row| row.on == 1))
    })
    .await
}

pub async fn enable_passkey_factor(
    store: &impl ListStore,
    user: UserId,
    now: Timestamp,
    codes: &[NewRecoveryCode],
) -> Result<PasskeyFactorEnabled, StoreError> {
    // Find the user, write the choice, then replace the recovery codes of a user with no active
    // TOTP factor (PKY-12, TFA-4). The second guard is false for a choice that exists.
    let mut list = List::default();
    find_user(&mut list, user);
    list.write_one(
        statement!(
            "sql/two_factor/passkey_factor_create.sql",
            text(user),
            now.unix_micros()
        ),
        Ok(PasskeyFactorEnabled::AlreadyOn),
    );
    let active = list.read(statement!(
        "sql/two_factor/passkey_factor_totp_active.sql" => ActiveRow,
        text(user)
    ));
    delete_codes_without_totp(&mut list, user);
    for code in codes {
        list.write(statement!(
            "sql/two_factor/recovery_code_create_without_totp.sql",
            text(code.id),
            text(user),
            i64::from(code.mac.version()),
            code.mac.as_bytes().as_slice(),
            code.created_at.unix_micros(),
            text(user),
        ));
    }
    end_skips(&mut list, user);
    list.run(store, |mut results| {
        let row = results.first(&active)?.ok_or(StoreError::InvalidRow)?;
        Ok(if row.active > 0 {
            PasskeyFactorEnabled::WithKeptCodes
        } else {
            PasskeyFactorEnabled::WithNewCodes
        })
    })
    .await
}

pub async fn disable_passkey_factor(
    store: &impl ListStore,
    user: UserId,
) -> Result<bool, StoreError> {
    // The statements of `end_skips` change rows only while the user has the choice. Thus they are
    // before the deletion. The guard is false with no choice, and for a deleted user (PKY-12,
    // TFA-5, STO-19).
    let mut list = List::default();
    end_skips(&mut list, user);
    delete_codes_without_totp(&mut list, user);
    list.write_one(
        statement!("sql/two_factor/passkey_factor_delete.sql", text(user)),
        Ok(false),
    );
    list.run(store, |_| Ok(true)).await
}

pub async fn delete_totp_if_passkey_factor(
    store: &impl ListStore,
    user: UserId,
) -> Result<FactorRemoval, StoreError> {
    // The statements of `end_skips` change rows only while the factor is active. Thus they are
    // before the deletion. The first guard is false with no active factor and for a deleted
    // user. The second guard is false with no choice (PKY-12, TFA-8, STO-19). The codes stay.
    let mut list = List::default();
    end_skips(&mut list, user);
    list.must_exist(active_totp(user), Ok(FactorRemoval::NotFound));
    list.must_exist(choice_of(user), Ok(FactorRemoval::LastFactor));
    let _deleted = list.read(delete_factor(user));
    list.run(store, |_| Ok(FactorRemoval::Removed)).await
}

pub async fn disable_passkey_factor_if_totp(
    store: &impl ListStore,
    user: UserId,
) -> Result<FactorRemoval, StoreError> {
    // As `delete_totp_if_passkey_factor`, with the two guards in the other sequence (PKY-12,
    // TFA-8, STO-19). The codes stay.
    let mut list = List::default();
    end_skips(&mut list, user);
    list.must_exist(choice_of(user), Ok(FactorRemoval::NotFound));
    list.must_exist(active_totp(user), Ok(FactorRemoval::LastFactor));
    list.write(statement!(
        "sql/two_factor/passkey_factor_delete_if_totp.sql",
        text(user),
        text(user)
    ));
    list.run(store, |_| Ok(FactorRemoval::Removed)).await
}

pub async fn count_recovery_codes(store: &impl ListStore, user: UserId) -> Result<u32, StoreError> {
    let mut list = List::default();
    let codes = list.read(codes_of(user));
    list.run(store, |mut results| {
        let row = results.first(&codes)?.ok_or(StoreError::InvalidRow)?;
        count(row.codes)
    })
    .await
}

pub async fn count_totp_with_key_version(
    store: &impl ListStore,
    version: u32,
) -> Result<u64, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/two_factor/totp_count_key_version.sql" => TotpCountRow,
        i64::from(version)
    ));
    list.run(store, |mut results| {
        let row = results.first(&rows)?.ok_or(StoreError::InvalidRow)?;
        u64::try_from(row.totp).map_err(|_| StoreError::InvalidRow)
    })
    .await
}

pub async fn count_recovery_codes_with_key_version(
    store: &impl ListStore,
    version: u32,
) -> Result<u64, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/two_factor/recovery_codes_count_key_version.sql" => CodesRow,
        i64::from(version)
    ));
    list.run(store, |mut results| {
        let row = results.first(&rows)?.ok_or(StoreError::InvalidRow)?;
        u64::try_from(row.codes).map_err(|_| StoreError::InvalidRow)
    })
    .await
}

/// Deletes the recovery codes of `user`, then writes `codes` (TFA-4).
fn write_codes<T>(list: &mut List<T>, user: UserId, codes: &[NewRecoveryCode]) {
    delete_codes(list, user);
    for code in codes {
        list.write(statement!(
            "sql/two_factor/recovery_code_create.sql",
            text(code.id),
            text(user),
            i64::from(code.mac.version()),
            code.mac.as_bytes().as_slice(),
            code.created_at.unix_micros(),
        ));
    }
}

/// Clears the skips of `user`, and refuses the skip of each sign-in that started (TFA-5).
/// The list of each change of a factor has it at a place where the factor is active.
fn end_skips<T>(list: &mut List<T>, user: UserId) {
    list.write(statement!(
        "sql/two_factor/sign_ins_refuse_skip.sql",
        text(user)
    ));
    list.write(statement!(
        "sql/two_factor/device_skips_clear.sql",
        text(user)
    ));
}

/// Finds the user `user` at the start of a list (STO-19). The function gives
/// [`StoreError::Deleted`] for an unknown user and for a deleted user.
fn find_user<T>(list: &mut List<T>, user: UserId) {
    list.must_exist(
        statement!("sql/two_factor/user_find.sql" => exists, text(user)),
        Err(StoreError::Deleted),
    );
}

/// Finds the active TOTP factor of `user`, for a guard (PKY-12, TFA-8).
fn active_totp(user: UserId) -> Statement {
    statement!("sql/two_factor/totp_active_exists.sql" => exists, text(user))
}

/// Finds the choice of `user` to use a passkey as a second factor, for a guard (PKY-12, TFA-8).
fn choice_of(user: UserId) -> Statement {
    statement!("sql/two_factor/passkey_factor_exists.sql" => exists, text(user))
}

/// Deletes the TOTP factor of `user` in each state, and gives its state (TFA-4, TFA-8).
fn delete_factor(user: UserId) -> Query<StatusRow> {
    statement!("sql/two_factor/totp_delete.sql" => StatusRow, text(user))
}

/// Gives `true` if the list deleted an active factor. A factor whose status is not readable was
/// possibly active. Thus the result is then also `true`, and the results keep the error (STO-3).
/// The list has no other read.
fn deleted_active(results: &mut Results, deleted: &Rows<StatusRow>) -> bool {
    let status = results.readable(deleted).pop().and_then(|row| {
        let status = TotpStatus::from_column(&row.status);
        results.keep(status.ok_or(StoreError::InvalidRow))
    });
    status == Some(TotpStatus::Active) || results.has_invalid()
}

/// Deletes the recovery codes of `user` if the user has no choice of a passkey (PKY-12).
fn delete_codes_without_choice<T>(list: &mut List<T>, user: UserId) {
    list.write(statement!(
        "sql/two_factor/recovery_codes_delete_without_choice.sql",
        text(user),
        text(user)
    ));
}

/// Deletes the recovery codes of `user` if the user has no active TOTP factor (PKY-12).
fn delete_codes_without_totp<T>(list: &mut List<T>, user: UserId) {
    list.write(statement!(
        "sql/two_factor/recovery_codes_delete_without_totp.sql",
        text(user),
        text(user)
    ));
}

fn delete_codes<T>(list: &mut List<T>, user: UserId) {
    list.write(statement!(
        "sql/two_factor/recovery_codes_delete.sql",
        text(user)
    ));
}

fn codes_of(user: UserId) -> Query<CodesRow> {
    statement!("sql/two_factor/recovery_codes_count.sql" => CodesRow, text(user))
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

/// Implements `TwoFactorStore` for a store that implements
/// [`ListStore`](crate::list::ListStore) (STO-2, STO-18).
#[doc(hidden)]
#[macro_export]
macro_rules! two_factor_store {
    ($store:ty) => {
        const _: () = {
            use $crate::two_factor as lists;
            use $crate::two_factor::reexport::{
                BoxFuture, Committed, EnrollmentId, StoreError, Tag, Timestamp, UserId,
            };
            use $crate::two_factor::types::{
                FactorRemoval, NewRecoveryCode, PasskeyFactorEnabled, StoredTotp, TwoFactorStore,
            };

            impl TwoFactorStore for $store {
                fn find_totp(
                    &self,
                    user: UserId,
                ) -> BoxFuture<'_, Result<Option<StoredTotp>, StoreError>> {
                    Box::pin(lists::find_totp(self, user))
                }

                fn write_pending_totp<'a>(
                    &'a self,
                    totp: &'a StoredTotp,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::write_pending_totp(self, totp))
                }

                fn activate_totp<'a>(
                    &'a self,
                    totp: &'a StoredTotp,
                    step: u64,
                    now: Timestamp,
                    created_after: Timestamp,
                    codes: &'a [NewRecoveryCode],
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::activate_totp(
                        self,
                        totp,
                        step,
                        now,
                        created_after,
                        codes,
                    ))
                }

                fn import_totp<'a>(
                    &'a self,
                    totp: &'a StoredTotp,
                    codes: &'a [NewRecoveryCode],
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::import_totp(self, totp, codes))
                }

                fn accept_totp_step<'a>(
                    &'a self,
                    totp: &'a StoredTotp,
                    step: u64,
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::accept_totp_step(self, totp, step))
                }

                fn delete_totp(&self, user: UserId) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::delete_totp(self, user))
                }

                fn delete_totp_committed(
                    &self,
                    user: UserId,
                ) -> BoxFuture<'_, Result<Committed<bool>, StoreError>> {
                    Box::pin(lists::delete_totp_committed(self, user))
                }

                fn delete_enrollment(
                    &self,
                    user: UserId,
                    enrollment: EnrollmentId,
                ) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::delete_enrollment(self, user, enrollment))
                }

                fn remove_factors(
                    &self,
                    user: UserId,
                    now: Timestamp,
                ) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::remove_factors(self, user, now))
                }

                fn remove_factors_committed(
                    &self,
                    user: UserId,
                    now: Timestamp,
                ) -> BoxFuture<'_, Result<Committed<bool>, StoreError>> {
                    Box::pin(lists::remove_factors_committed(self, user, now))
                }

                fn replace_recovery_codes<'a>(
                    &'a self,
                    user: UserId,
                    codes: &'a [NewRecoveryCode],
                ) -> BoxFuture<'a, Result<bool, StoreError>> {
                    Box::pin(lists::replace_recovery_codes(self, user, codes))
                }

                fn use_recovery_code<'a>(
                    &'a self,
                    user: UserId,
                    mac: &'a Tag,
                    now: Timestamp,
                ) -> BoxFuture<'a, Result<Option<u32>, StoreError>> {
                    Box::pin(lists::use_recovery_code(self, user, mac, now))
                }

                fn has_passkey_factor(
                    &self,
                    user: UserId,
                ) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::has_passkey_factor(self, user))
                }

                fn enable_passkey_factor<'a>(
                    &'a self,
                    user: UserId,
                    now: Timestamp,
                    codes: &'a [NewRecoveryCode],
                ) -> BoxFuture<'a, Result<PasskeyFactorEnabled, StoreError>> {
                    Box::pin(lists::enable_passkey_factor(self, user, now, codes))
                }

                fn disable_passkey_factor(
                    &self,
                    user: UserId,
                ) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::disable_passkey_factor(self, user))
                }

                fn delete_totp_if_passkey_factor(
                    &self,
                    user: UserId,
                ) -> BoxFuture<'_, Result<FactorRemoval, StoreError>> {
                    Box::pin(lists::delete_totp_if_passkey_factor(self, user))
                }

                fn disable_passkey_factor_if_totp(
                    &self,
                    user: UserId,
                ) -> BoxFuture<'_, Result<FactorRemoval, StoreError>> {
                    Box::pin(lists::disable_passkey_factor_if_totp(self, user))
                }

                fn count_recovery_codes(
                    &self,
                    user: UserId,
                ) -> BoxFuture<'_, Result<u32, StoreError>> {
                    Box::pin(lists::count_recovery_codes(self, user))
                }

                fn count_totp_with_key_version(
                    &self,
                    version: u32,
                ) -> BoxFuture<'_, Result<u64, StoreError>> {
                    Box::pin(lists::count_totp_with_key_version(self, version))
                }

                fn count_recovery_codes_with_key_version(
                    &self,
                    version: u32,
                ) -> BoxFuture<'_, Result<u64, StoreError>> {
                    Box::pin(lists::count_recovery_codes_with_key_version(self, version))
                }
            }
        };
    };
}

/// The types of the signatures, for the macro `two_factor_store!`.
#[doc(hidden)]
pub mod reexport {
    pub use pqauth_core::ports::BoxFuture;
    pub use pqauth_core::store::{Committed, StoreError};
    pub use pqauth_crypto::mac::Tag;
    pub use pqauth_types::{EnrollmentId, Timestamp, UserId};
}

#[cfg(not(target_arch = "wasm32"))]
two_factor_store!(crate::SqliteStore);
