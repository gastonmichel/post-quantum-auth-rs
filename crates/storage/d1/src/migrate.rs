//! The driver of the migration runner on D1 (STO-7, STO-18).

use pqauth_core::ports::BoxFuture;
use pqauth_core::store::StoreError;
use pqauth_store_sql::{Applied, Migration, MigrationDriver, MigrationError};
use pqauth_store_sqlite::list::{Columns, List, Query, Row, Statement};
use pqauth_store_sqlite::migrations::{
    MIGRATION_FIND, MIGRATION_RECORD, MIGRATIONS_APPLIED, MIGRATIONS_PREPARE, disabled_in,
    plan_text,
};
use pqauth_types::Timestamp;
use serde_json::{Map, Value as Json};

use crate::D1Store;
use crate::lists::columns;

impl D1Store {
    /// Applies each migration that the database did not get (STO-7).
    ///
    /// `now` comes from the clock port. Two Workers can call this function at the same time. Then
    /// the database gets each migration one time, and no call gets an error for this cause. The
    /// count is the count of the migrations that the database did not have when the call read it.
    ///
    /// # Errors
    ///
    /// Each error of [`pqauth_store_sql::migrate`]. The migration of the error has no effect.
    pub async fn migrate(&self, now: Timestamp) -> Result<usize, MigrationError> {
        pqauth_store_sql::migrate(self, self.migrations, now).await
    }

    /// The check at startup (STO-7). It writes nothing. D1 always enforces foreign keys (STO-14).
    /// Thus this check does not examine them.
    ///
    /// # Errors
    ///
    /// Each error of [`pqauth_store_sql::check`].
    pub async fn check(&self) -> Result<(), MigrationError> {
        pqauth_store_sql::check(self, self.migrations).await
    }
}

/// The statement that shows if the database has the table of the migrations.
const MIGRATIONS_EXIST: &str = include_str!("../sql/migrations_exist.sql");

/// The statement `sql` with no parameters.
fn plain(sql: &'static str) -> Statement {
    let values = Vec::new();
    Statement { sql, values }
}

impl D1Store {
    async fn applied_rows(&self) -> Result<Vec<Applied>, StoreError> {
        // D1 refuses a statement with a table that does not exist. Thus this query is separate.
        let table = self.db.prepare(MIGRATIONS_EXIST).first::<Json>(None).await;
        if table.map_err(|_| StoreError::Unavailable)?.is_none() {
            return Ok(Vec::new());
        }
        let rows = self.db.prepare(MIGRATIONS_APPLIED).all().await;
        let rows = rows.map_err(|_| StoreError::Unavailable)?;
        let rows = rows.results::<Map<String, Json>>();
        let mut applied = Vec::new();
        for row in rows.map_err(|_| StoreError::InvalidRow)? {
            let mut row = columns(row)?;
            let version: i64 = row.take("version")?;
            let namespace: String = row.take("namespace")?;
            if disabled_in(self.migrations, &namespace) {
                continue;
            }
            applied.push(Applied {
                namespace,
                version: u32::try_from(version).map_err(|_| StoreError::InvalidRow)?,
                checksum: row.take("checksum")?,
            });
        }
        Ok(applied)
    }

    async fn apply_one(
        &self,
        migration: &Migration,
        applied_at: Timestamp,
    ) -> Result<(), StoreError> {
        let mut list = List::default();
        list.write(plain(migration.sql));
        list.write(Statement {
            sql: MIGRATION_RECORD,
            values: vec![
                migration.namespace.into(),
                i64::from(migration.version).into(),
                migration.checksum().as_slice().into(),
                applied_at.unix_micros().into(),
            ],
        });
        let Err(error) = list.run(self, |_| Ok(())).await else {
            return Ok(());
        };
        // A different run can apply the migration after this run read the applied list. Then the
        // batch fails, because a table or the record is there, and D1 rolls it back.
        let found = self.checksum(migration).await;
        let same = found.is_ok_and(|found| found.as_deref() == Some(&migration.checksum()));
        if same { Ok(()) } else { Err(error) }
    }

    /// Gives the checksum in the record of `migration`, if the database has the record.
    async fn checksum(&self, migration: &Migration) -> Result<Option<Vec<u8>>, StoreError> {
        let mut list = List::default();
        let rows = list.read(Query::<Checksum>::new(Statement {
            sql: MIGRATION_FIND,
            values: vec![
                migration.namespace.into(),
                i64::from(migration.version).into(),
            ],
        }));
        let found = list.run(self, |mut results| results.first(&rows)).await;
        Ok(found?.map(|Checksum(checksum)| checksum))
    }
}

/// The row of `migration_find.sql`.
struct Checksum(Vec<u8>);

impl Row for Checksum {
    fn read(mut columns: Columns) -> Result<Self, StoreError> {
        columns.take("checksum").map(Self)
    }
}

impl MigrationDriver for D1Store {
    fn prepare(&self) -> BoxFuture<'_, Result<(), StoreError>> {
        let mut list = List::default();
        list.write(plain(MIGRATIONS_PREPARE));
        Box::pin(list.run(self, |_| Ok(())))
    }

    fn applied(&self) -> BoxFuture<'_, Result<Vec<Applied>, StoreError>> {
        Box::pin(self.applied_rows())
    }

    /// One batch has the full file and its record.
    fn apply<'a>(
        &'a self,
        migration: &'a Migration,
        applied_at: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(self.apply_one(migration, applied_at))
    }

    /// The same statements as [`MigrationDriver::prepare`] and [`MigrationDriver::apply`], with no
    /// transaction. D1 refuses a statement that starts a transaction (STO-13). Thus the external
    /// tool must run the text as one atomic operation.
    fn plan_script(&self, pending: &[&Migration], applied_at: Timestamp) -> String {
        plan_text(pending, applied_at, None)
    }
}
