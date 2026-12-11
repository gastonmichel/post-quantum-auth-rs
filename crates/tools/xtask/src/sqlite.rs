//! The SQLite part of `cargo xtask db prepare` (QA-16, STO-18).
//!
//! SQLite has no server. The xtask makes a database file in a new directory, applies
//! the migration files of the SQLite store with `cargo sqlx migrate run`, and writes
//! the `.sqlx` data with `cargo sqlx prepare`.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// The variable that the sqlx macros of the SQLite store read (STO-18).
pub const URL_VARIABLE: &str = "PQAUTH_SQLX_SQLITE_URL";

/// Gives the migration directories of the SQLite store, in the sequence of
/// application (STO-7, STO-17).
#[must_use]
pub fn migration_directories(workspace: &Path) -> Vec<PathBuf> {
    vec![workspace.join("crates/storage/sqlite/migrations/kernel")]
}

/// Gives the directories of the SQLite store crates that use the checked macros of sqlx.
#[must_use]
pub fn prepare_crates(workspace: &Path) -> Vec<PathBuf> {
    vec![workspace.join("crates/storage/sqlite")]
}

/// Gives the URL of the database file `file`. The driver creates the file if it does not exist.
#[must_use]
pub fn database_url(file: &Path) -> String {
    format!("sqlite://{}?mode=rwc", file.display())
}

/// Gives the arguments of `cargo` that apply the files of `source` to the database `url`.
#[must_use]
pub fn migrate_args(url: &str, source: &Path) -> Vec<OsString> {
    ["sqlx", "migrate", "run", "--database-url", url, "--source"]
        .into_iter()
        .map(OsString::from)
        .chain([source.as_os_str().to_owned()])
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn sto_17_the_migrations_are_the_kernel_directory_of_the_sqlite_store() {
        assert_eq!(
            migration_directories(Path::new("/w")),
            vec![PathBuf::from("/w/crates/storage/sqlite/migrations/kernel")]
        );
    }

    #[test]
    fn sto_18_db_prepare_writes_the_data_of_the_sqlite_store() {
        assert_eq!(
            prepare_crates(Path::new("/w")),
            vec![PathBuf::from("/w/crates/storage/sqlite")]
        );
    }

    #[test]
    fn qa_16_the_database_of_db_prepare_is_a_file_that_the_driver_creates() {
        assert_eq!(
            database_url(Path::new("/tmp/run/prepare.db")),
            "sqlite:///tmp/run/prepare.db?mode=rwc"
        );
    }

    #[test]
    fn qa_16_cargo_sqlx_applies_the_migration_files_of_one_directory() {
        let args = migrate_args("sqlite:///r/p.db?mode=rwc", Path::new("/w/m/kernel"));
        assert_eq!(
            args,
            [
                "sqlx",
                "migrate",
                "run",
                "--database-url",
                "sqlite:///r/p.db?mode=rwc",
                "--source",
                "/w/m/kernel"
            ]
        );
    }
}
