//! The forward-only migration runner and its driver trait (STO-7).
//!
//! The logic is here. Each store crate gives a small driver for its database.

use pqauth_core::ports::{BoxFuture, MaybeSend, MaybeSync};
use pqauth_core::store::StoreError;
use pqauth_types::Timestamp;

use crate::migration::{Applied, Migration, MigrationError, plan};

/// The database operations of the runner. A store crate implements them (STO-7).
pub trait MigrationDriver: MaybeSend + MaybeSync {
    /// Creates the table `pqauth_migrations` if it does not exist.
    fn prepare(&self) -> BoxFuture<'_, Result<(), StoreError>>;

    /// Gives the rows of `pqauth_migrations`. Gives an empty list if the table does not exist.
    fn applied(&self) -> BoxFuture<'_, Result<Vec<Applied>, StoreError>>;

    /// Runs the file and writes its row with the checksum and `applied_at`, in one transaction.
    fn apply<'a>(
        &'a self,
        migration: &'a Migration,
        applied_at: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>>;

    /// Gives the text of the statements that [`migrate`] runs to apply `pending` with the
    /// time `applied_at`, for `auth migrate --plan` (PLT-3, STO-7).
    ///
    /// The text has each transaction, the creation of `pqauth_migrations`, each migration
    /// and its row in `pqauth_migrations`. D1 refuses a transaction statement (STO-13). Thus its
    /// text has none. An external tool can run the text on a plain
    /// connection. Then the check at startup passes. This function writes nothing and
    /// reads nothing.
    fn plan_script(&self, pending: &[&Migration], applied_at: Timestamp) -> String;
}

/// Applies each migration that the database did not get, in the sequence of the list.
///
/// Migrations never run without an explicit call (STO-7). `now` comes from the
/// clock port. Gives the count of migrations that the call applied.
///
/// # Errors
///
/// An error of [`plan`], or the first error of the database. The migrations before
/// the error stay applied. The migration of the error has no effect.
pub async fn migrate<D: MigrationDriver + ?Sized>(
    driver: &D,
    migrations: &[Migration],
    now: Timestamp,
) -> Result<usize, MigrationError> {
    driver.prepare().await?;
    let applied = driver.applied().await?;
    let pending = plan(migrations, &applied)?;
    for migration in &pending {
        driver.apply(migration, now).await?;
    }
    Ok(pending.len())
}

/// Compares the applied migrations with the embedded migrations, at startup (STO-7).
///
/// This call writes nothing.
///
/// # Errors
///
/// [`MigrationError::Pending`] if the schema is older than the embedded migrations.
/// Then the library must not serve requests. Also each error of [`plan`].
pub async fn check<D: MigrationDriver + ?Sized>(
    driver: &D,
    migrations: &[Migration],
) -> Result<(), MigrationError> {
    let applied = driver.applied().await?;
    match plan(migrations, &applied)?.len() {
        0 => Ok(()),
        count => Err(MigrationError::Pending { count }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// A driver in memory. It can fail at one version.
    #[derive(Default)]
    struct FakeDriver {
        prepared: Mutex<bool>,
        rows: Mutex<Vec<Applied>>,
        times: Mutex<Vec<Timestamp>>,
        fail_at: Option<u32>,
    }

    impl MigrationDriver for FakeDriver {
        fn prepare(&self) -> BoxFuture<'_, Result<(), StoreError>> {
            *self.prepared.lock().unwrap() = true;
            Box::pin(async { Ok(()) })
        }

        fn applied(&self) -> BoxFuture<'_, Result<Vec<Applied>, StoreError>> {
            let rows = self.rows.lock().unwrap().clone();
            Box::pin(async move { Ok(rows) })
        }

        fn apply<'a>(
            &'a self,
            migration: &'a Migration,
            applied_at: Timestamp,
        ) -> BoxFuture<'a, Result<(), StoreError>> {
            let result = if self.fail_at == Some(migration.version) {
                Err(StoreError::Unavailable)
            } else {
                self.rows.lock().unwrap().push(Applied {
                    namespace: migration.namespace.to_owned(),
                    version: migration.version,
                    checksum: migration.checksum().to_vec(),
                });
                self.times.lock().unwrap().push(applied_at);
                Ok(())
            };
            Box::pin(async move { result })
        }

        fn plan_script(&self, _pending: &[&Migration], _applied_at: Timestamp) -> String {
            String::new()
        }
    }

    const LIST: [Migration; 2] = [
        Migration {
            namespace: "kernel",
            version: 1,
            sql: "CREATE TABLE a (x int);",
        },
        Migration {
            namespace: "kernel",
            version: 2,
            sql: "CREATE TABLE b (x int);",
        },
    ];

    fn now() -> Timestamp {
        Timestamp::from_unix_micros(1_796_460_191_000_000).unwrap()
    }

    /// Polls a future that is ready at once. The fake driver never waits.
    fn block_on<F: core::future::Future>(future: F) -> F::Output {
        let mut future = core::pin::pin!(future);
        let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
        match future.as_mut().poll(&mut cx) {
            core::task::Poll::Ready(value) => value,
            core::task::Poll::Pending => panic!("the fake driver does not wait"),
        }
    }

    #[test]
    fn sto_7_migrate_creates_the_table_and_applies_the_pending_files_with_the_time_of_the_clock() {
        let driver = FakeDriver::default();
        assert_eq!(block_on(migrate(&driver, &LIST[..1], now())), Ok(1));
        assert_eq!(block_on(migrate(&driver, &LIST, now())), Ok(1));
        assert_eq!(block_on(migrate(&driver, &LIST, now())), Ok(0));
        assert!(*driver.prepared.lock().unwrap());
        let versions: Vec<u32> = driver
            .rows
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.version)
            .collect();
        assert_eq!(versions, vec![1, 2]);
        assert_eq!(*driver.times.lock().unwrap(), vec![now(), now()]);
    }

    #[test]
    fn sto_7_migrate_stops_at_the_first_error_and_keeps_the_earlier_migrations() {
        let driver = FakeDriver {
            fail_at: Some(2),
            ..FakeDriver::default()
        };
        assert_eq!(
            block_on(migrate(&driver, &LIST, now())),
            Err(MigrationError::Store(StoreError::Unavailable))
        );
        assert_eq!(driver.rows.lock().unwrap().len(), 1);
    }

    #[test]
    fn sto_7_the_check_at_startup_refuses_a_schema_that_is_older_and_writes_nothing() {
        let driver = FakeDriver::default();
        assert_eq!(
            block_on(check(&driver, &LIST)),
            Err(MigrationError::Pending { count: 2 })
        );
        assert!(!*driver.prepared.lock().unwrap());
        block_on(migrate(&driver, &LIST, now())).unwrap();
        assert_eq!(block_on(check(&driver, &LIST)), Ok(()));
    }

    #[test]
    fn sto_7_the_check_at_startup_refuses_a_changed_migration() {
        let driver = FakeDriver::default();
        block_on(migrate(&driver, &LIST, now())).unwrap();
        let changed = [
            LIST[0],
            Migration {
                sql: "CREATE TABLE b (y int);",
                ..LIST[1]
            },
        ];
        assert!(matches!(
            block_on(check(&driver, &changed)),
            Err(MigrationError::Changed { version: 2, .. })
        ));
        assert!(matches!(
            block_on(migrate(&driver, &changed, now())),
            Err(MigrationError::Changed { version: 2, .. })
        ));
    }
}
