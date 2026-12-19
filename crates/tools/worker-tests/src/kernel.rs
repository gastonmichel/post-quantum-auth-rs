//! The store of the conformance cases on D1, and its fixtures (QA-3).
//!
//! The store is [`D1Store`]. The fixtures run the SQL files of the tests of the SQLite store. The
//! compiler does not examine the rows of these files.

use std::sync::Arc;

use pqauth_core::SqlCounters as _;
use pqauth_core::ports::{BoxFuture, Clock, Entropy, KeyValue};
use pqauth_core::store::StoreError;
use pqauth_store_d1::D1Store;
use pqauth_store_sqlite::list::{Columns, List, Query, Row, Statement, Value};
use pqauth_testkit::conformance::{ConformanceCounters, ConformanceStore, RecoveryCodeRow};
use pqauth_types::{ChallengeId, PrincipalId, PrincipalKind, Timestamp, UserId};

use crate::applied::migrate;
use crate::check::Check;
use crate::database::message;
use crate::serve::{Context, database};

/// Makes the statement of a fixture of the SQLite store.
macro_rules! statement {
    ($path:literal $(, $value:expr)* $(,)?) => {
        Statement {
            sql: include_str!(concat!("../../../storage/sqlite/tests/sql/", $path)),
            values: vec![$(Value::from($value)),*],
        }
    };
}

/// Makes a test of each case, and the test `$all`, which shows that no case is missing. A case
/// that fails panics, and the runtime gives the failure.
macro_rules! cases {
    ($all:ident, $cases:ident; $($name:ident),* $(,)?) => {
        $(
            pub(crate) async fn $name(context: $crate::serve::Context) -> $crate::check::Check {
                let case = $crate::kernel::Case::new(context).await?;
                pqauth_testkit::conformance::$name(case).await;
                Ok(())
            }
        )*

        pub(crate) async fn $all(_: $crate::serve::Context) -> $crate::check::Check {
            let mut found = vec![$(stringify!($name)),*];
            let mut expected = pqauth_testkit::conformance::$cases.to_vec();
            found.sort_unstable();
            expected.sort_unstable();
            $crate::check::equal(&found, &expected)
        }
    };
}
pub(crate) use cases;
pub(crate) use statement;

/// The columns of a row, with no check of the compiler.
struct Raw(Columns);

impl Row for Raw {
    fn read(columns: Columns) -> Result<Self, StoreError> {
        Ok(Self(columns))
    }
}

/// Reads a value that has a text form.
fn parse<T: core::str::FromStr>(text: &str) -> Result<T, StoreError> {
    text.parse().map_err(|_| StoreError::InvalidRow)
}

fn time(micros: i64) -> Result<Timestamp, StoreError> {
    Timestamp::from_unix_micros(micros).map_err(|_| StoreError::InvalidRow)
}

fn number(value: i64) -> Result<u32, StoreError> {
    u32::try_from(value).map_err(|_| StoreError::InvalidRow)
}

impl Raw {
    fn recovery_code(mut self) -> Result<RecoveryCodeRow, StoreError> {
        let mac: Vec<u8> = self.0.take("mac")?;
        Ok((
            parse(&self.0.take::<String>("id")?)?,
            number(self.0.take("mac_key_version")?)?,
            mac.try_into().map_err(|_| StoreError::InvalidRow)?,
            time(self.0.take("created_at")?)?,
            self.0
                .take::<Option<i64>>("used_at")?
                .map(time)
                .transpose()?,
        ))
    }
}

/// The store of one case.
pub(crate) struct Case {
    store: D1Store,
    context: Context,
}

impl Case {
    /// Makes the tables and the store.
    pub(crate) async fn new(context: Context) -> Check<Self> {
        migrate(&context.db).await?;
        let store = D1Store::new(database(&context.env, context.index).map_err(message)?);
        Ok(Self { store, context })
    }

    /// Runs one write. Gives `true` if it changed one row.
    async fn changes_one(&self, statement: Statement) -> Result<bool, StoreError> {
        let mut list = List::default();
        list.write_one(statement, Ok(false));
        list.run(&self.store, |_| Ok(true)).await
    }

    async fn rows(&self, statement: Statement) -> Result<Vec<Raw>, StoreError> {
        let mut list = List::default();
        let rows = list.read(Query::new(statement));
        list.run(&self.store, |mut results| results.all(&rows))
            .await
    }

    /// Gives the column `name` of the first row. A fixture that fails stops the case.
    pub(crate) async fn value<T: pqauth_store_sqlite::list::Column>(
        &self,
        statement: Statement,
        name: &str,
    ) -> Option<T> {
        let found = self.rows(statement).await;
        assert_eq!(found.as_ref().err(), None);
        let value = found.unwrap_or_default().pop()?.0.take(name);
        assert_eq!(value.as_ref().err(), None);
        value.ok()
    }
}

impl ConformanceCounters for Case {
    fn counters(&self, clock: Arc<dyn Clock>, entropy: Arc<dyn Entropy>) -> Arc<dyn KeyValue> {
        let db = database(&self.context.env, self.context.index);
        let Ok(db) = db else {
            unreachable!("the runtime has the database of each test");
        };
        Box::new(D1Store::new(db)).into_key_value(clock, entropy)
    }

    fn counter_rows(&self) -> BoxFuture<'_, u64> {
        Box::pin(async move {
            let count = self.value::<i64>(statement!("counters_count.sql"), "count(*)");
            count.await.map_or(0, i64::unsigned_abs)
        })
    }
}

impl ConformanceStore for Case {
    type Store = D1Store;

    fn store(&self) -> &D1Store {
        &self.store
    }

    fn mark_user_deleted(&self, id: UserId, at: Timestamp) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let mark = statement!("user_mark_deleted.sql", at.unix_micros(), id.to_string());
            assert_eq!(self.changes_one(mark).await, Ok(true));
        })
    }

    fn delete_principal(&self, id: PrincipalId) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let delete = statement!("principal_delete.sql", id.to_string());
            assert_eq!(self.changes_one(delete).await, Ok(true));
        })
    }

    fn set_user_image<'a>(&'a self, id: UserId, url: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let set = statement!("user_set_image.sql", url, id.to_string());
            assert_eq!(self.changes_one(set).await, Ok(true));
        })
    }

    fn principal_kind(&self, id: PrincipalId) -> BoxFuture<'_, Option<PrincipalKind>> {
        Box::pin(async move {
            let kind = statement!("principal_kind.sql", id.to_string());
            let kind = self.value::<String>(kind, "kind").await?;
            let kind = parse(&kind);
            assert_eq!(kind.as_ref().err(), None);
            kind.ok()
        })
    }

    fn insert_user_row_of_kind<'a>(
        &'a self,
        id: UserId,
        kind: &'a PrincipalKind,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let id = id.to_string();
            let kind = kind.as_str();
            let principal = statement!("principal_insert.sql", id.as_str(), kind, 0);
            assert_eq!(self.changes_one(principal).await, Ok(true));
            let user = statement!("user_row_insert.sql", id, 0, 0);
            match self.changes_one(user).await {
                Ok(written) => written,
                Err(error) => {
                    assert_eq!(error, StoreError::Constraint);
                    false
                }
            }
        })
    }

    fn challenge_attempts(&self, id: ChallengeId) -> BoxFuture<'_, Option<u32>> {
        Box::pin(async move {
            let attempts = statement!("challenge_attempts.sql", id.to_string());
            let attempts = self.value::<i64>(attempts, "attempts").await?;
            u32::try_from(attempts).ok()
        })
    }

    fn insert_counter<'a>(&'a self, key: &'a str, window_end: Timestamp) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let insert = statement!("counter_insert.sql", key, window_end.unix_micros());
            assert_eq!(self.changes_one(insert).await, Ok(true));
        })
    }

    fn counter_exists<'a>(&'a self, key: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let found = self.rows(statement!("counter_find.sql", key)).await;
            assert_eq!(found.as_ref().err(), None);
            found.is_ok_and(|rows| !rows.is_empty())
        })
    }

    fn recovery_code_rows(&self, user: UserId) -> BoxFuture<'_, Vec<RecoveryCodeRow>> {
        Box::pin(async move {
            let find = statement!("recovery_codes_find.sql", user.to_string());
            let rows = self.rows(find).await;
            let rows = rows.and_then(|rows| rows.into_iter().map(Raw::recovery_code).collect());
            assert_eq!(rows.as_ref().err(), None);
            rows.unwrap_or_default()
        })
    }
}
