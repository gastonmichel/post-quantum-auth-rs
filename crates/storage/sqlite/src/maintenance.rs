//! The lists of `MaintenanceStore` for SQLite and D1 (STO-3, STO-9, STO-18).
//!
//! The macro [`maintenance_store!`](crate::maintenance_store) makes the implementation of the
//! trait for a store that runs lists.

use pqauth_core::store::StoreError;
use pqauth_types::{Timestamp, UserId};

use crate::convert::{id, text};
use crate::counters::delete_expired_counters as expired_counters;
use crate::list::{List, ListStore, Results, Rows, Statement, changes_one, row, statement};

row! { pub(crate) ChangesRow { rows: i64 } }
row! { UserRow { id: String } }

pub async fn delete_expired_sessions(
    store: &impl ListStore,
    now: Timestamp,
    limit: u32,
) -> Result<u64, StoreError> {
    let now = now.unix_micros();
    let delete = statement!(
        "sql/kernel/sessions_delete_expired.sql",
        now,
        now,
        now,
        now,
        i64::from(limit),
    );
    count_changes(store, delete).await
}

pub async fn delete_expired_challenges(
    store: &impl ListStore,
    now: Timestamp,
    limit: u32,
) -> Result<u64, StoreError> {
    let delete = statement!(
        "sql/kernel/challenges_delete_expired.sql",
        now.unix_micros(),
        i64::from(limit),
    );
    count_changes(store, delete).await
}

pub async fn delete_expired_counters(
    store: &impl ListStore,
    now: Timestamp,
    limit: u32,
) -> Result<u64, StoreError> {
    let delete = expired_counters(now.unix_micros(), i64::from(limit));
    count_changes(store, delete).await
}

pub async fn list_deleted_users(
    store: &impl ListStore,
    before: Timestamp,
    after: Option<UserId>,
    limit: u32,
) -> Result<Vec<UserId>, StoreError> {
    let mut list = List::default();
    let rows = list.read(statement!(
        "sql/kernel/users_list_deleted.sql" => UserRow,
        before.unix_micros(),
        after.map(text),
        after.map(text),
        i64::from(limit),
    ));
    list.run(store, |mut results| {
        let rows = results.all(&rows)?;
        rows.iter().map(|row| id(&row.id)).collect()
    })
    .await
}

pub async fn purge_deleted_user(
    store: &impl ListStore,
    user: UserId,
    before: Timestamp,
) -> Result<bool, StoreError> {
    let purge = statement!(
        "sql/kernel/user_purge_deleted_before.sql",
        text(user),
        before.unix_micros(),
    );
    changes_one(store, purge).await
}

/// Runs one write and gives the count of the rows that it changed, with no row of a cascade. The
/// result has one row. Thus its size does not depend on the limit of the write (STO-9).
pub(crate) async fn count_changes(
    store: &impl ListStore,
    write: Statement,
) -> Result<u64, StoreError> {
    let mut list = List::default();
    let changes = write_counted(&mut list, write);
    list.run(store, |mut results| counted(&mut results, &changes))
        .await
}

/// Adds a write to `list`, and the read of the count of the rows that it changed.
pub(crate) fn write_counted<T>(list: &mut List<T>, write: Statement) -> Rows<ChangesRow> {
    list.write(write);
    list.read(statement!("sql/kernel/changes_count.sql" => ChangesRow))
}

/// Gives the count of [`write_counted`].
pub(crate) fn counted(
    results: &mut Results,
    changes: &Rows<ChangesRow>,
) -> Result<u64, StoreError> {
    let row = results.first(changes)?.ok_or(StoreError::InvalidRow)?;
    u64::try_from(row.rows).map_err(|_| StoreError::InvalidRow)
}

/// Implements `MaintenanceStore` for a store that implements
/// [`ListStore`](crate::list::ListStore) (STO-2, STO-18).
#[doc(hidden)]
#[macro_export]
macro_rules! maintenance_store {
    ($store:ty) => {
        const _: () = {
            use $crate::maintenance as lists;
            use $crate::maintenance::reexport::{
                BoxFuture, MaintenanceStore, StoreError, Timestamp, UserId,
            };

            impl MaintenanceStore for $store {
                fn delete_expired_sessions(
                    &self,
                    now: Timestamp,
                    limit: u32,
                ) -> BoxFuture<'_, Result<u64, StoreError>> {
                    Box::pin(lists::delete_expired_sessions(self, now, limit))
                }

                fn delete_expired_challenges(
                    &self,
                    now: Timestamp,
                    limit: u32,
                ) -> BoxFuture<'_, Result<u64, StoreError>> {
                    Box::pin(lists::delete_expired_challenges(self, now, limit))
                }

                fn delete_expired_counters(
                    &self,
                    now: Timestamp,
                    limit: u32,
                ) -> BoxFuture<'_, Result<u64, StoreError>> {
                    Box::pin(lists::delete_expired_counters(self, now, limit))
                }

                fn list_deleted_users(
                    &self,
                    before: Timestamp,
                    after: Option<UserId>,
                    limit: u32,
                ) -> BoxFuture<'_, Result<Vec<UserId>, StoreError>> {
                    Box::pin(lists::list_deleted_users(self, before, after, limit))
                }

                fn purge_deleted_user(
                    &self,
                    user: UserId,
                    before: Timestamp,
                ) -> BoxFuture<'_, Result<bool, StoreError>> {
                    Box::pin(lists::purge_deleted_user(self, user, before))
                }
            }
        };
    };
}

/// The types of the signatures, for the macro `maintenance_store!`.
#[doc(hidden)]
pub mod reexport {
    pub use pqauth_core::maintenance::MaintenanceStore;
    pub use pqauth_core::ports::BoxFuture;
    pub use pqauth_core::store::StoreError;
    pub use pqauth_types::{Timestamp, UserId};
}

#[cfg(not(target_arch = "wasm32"))]
maintenance_store!(crate::SqliteStore);
