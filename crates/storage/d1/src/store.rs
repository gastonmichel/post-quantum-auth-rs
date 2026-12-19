//! The D1 store (STO-2).

use pqauth_store_sql::Migration;
use pqauth_store_sqlite::MIGRATIONS;
use worker::D1Database;

/// The repository traits on D1 (STO-2).
#[derive(Debug)]
pub struct D1Store {
    pub(crate) db: D1Database,
    /// The migrations of this build (STO-7).
    pub(crate) migrations: &'static [Migration],
}

impl D1Store {
    /// Makes a store on the binding `db`.
    #[must_use]
    pub fn new(db: D1Database) -> Self {
        Self::with_migrations(db, MIGRATIONS)
    }

    /// Makes a store with the migrations `migrations` in the place of the files of this build. Only
    /// a test uses it, because a test Worker has each cargo feature.
    #[doc(hidden)]
    #[must_use]
    pub fn with_migrations(db: D1Database, migrations: &'static [Migration]) -> Self {
        Self { db, migrations }
    }
}
