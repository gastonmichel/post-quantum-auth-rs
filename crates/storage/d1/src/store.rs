//! The D1 store (STO-2).

use std::sync::Arc;

use pqauth_store_sql::Migration;
use pqauth_store_sqlite::MIGRATIONS;
use worker::D1Database;

/// The repository traits on D1 (STO-2). A clone uses the same binding.
#[derive(Debug, Clone)]
pub struct D1Store {
    /// `D1Database` does not implement `Clone`. Thus the clones share one value.
    pub(crate) db: Arc<D1Database>,
    /// The migrations of this build (STO-7).
    pub(crate) migrations: &'static [Migration],
}

impl D1Store {
    /// Makes a store on the binding `db`.
    #[must_use]
    pub fn new(db: D1Database) -> Self {
        let migrations = MIGRATIONS;
        let db = Arc::new(db);
        Self { db, migrations }
    }

    /// Makes a store with the migrations `migrations` in the place of the files of this build. Only
    /// a test uses it, because a test Worker has each cargo feature. The cargo feature
    /// `test-support` adds it. Do not enable this feature in an application. With a list that is
    /// not complete, the check at startup accepts a database that does not have each table.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    #[must_use]
    pub fn with_migrations(db: D1Database, migrations: &'static [Migration]) -> Self {
        let db = Arc::new(db);
        Self { db, migrations }
    }
}
