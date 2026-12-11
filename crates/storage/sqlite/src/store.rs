//! The SQLite store (STO-2).

use sqlx::{Sqlite, SqlitePool, Transaction};

/// The kernel repository traits on SQLite (STO-2).
///
/// The application makes the pool. Each connection of the pool must enforce foreign
/// keys (STO-14). The check at startup refuses a connection that does not.
#[derive(Debug, Clone)]
pub struct SqliteStore {
    pub(crate) pool: SqlitePool,
}

impl SqliteStore {
    /// Makes a store on `pool`.
    #[must_use]
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    /// Starts a transaction that holds the write lock at once (`BEGIN IMMEDIATE`).
    ///
    /// A batch of STO-2 and each step of the migration runner use it.
    pub(crate) async fn begin(&self) -> Result<Transaction<'static, Sqlite>, sqlx::Error> {
        self.pool
            .begin_with(include_str!("../sql/kernel/transaction_begin.sql"))
            .await
    }
}
