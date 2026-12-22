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
    vec![
        workspace.join("crates/storage/sqlite/migrations/kernel"),
        workspace.join("crates/storage/sqlite/migrations/credentials"),
        workspace.join("crates/storage/sqlite/migrations/passwordless"),
        workspace.join("crates/storage/sqlite/migrations/two_factor"),
        workspace.join("crates/storage/sqlite/migrations/oauth_client"),
        workspace.join("crates/storage/sqlite/migrations/tokens"),
        workspace.join("crates/storage/sqlite/migrations/api_keys"),
        workspace.join("crates/storage/sqlite/migrations/organizations"),
        workspace.join("crates/storage/sqlite/migrations/admin"),
        workspace.join("crates/storage/sqlite/migrations/oauth_provider"),
        workspace.join("crates/storage/sqlite/migrations/passkeys"),
    ]
}

/// Copies the files of each migration directory into `target`, in one sequence.
///
/// `cargo sqlx migrate run` reads one directory, and each feature starts its versions
/// at 1 (STO-7). Thus each file gets a new name: the position in the sequence, the
/// namespace, and the old name. The application order stays the same.
///
/// # Errors
///
/// An error of the file system.
pub fn join_migrations(directories: &[PathBuf], target: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(target)?;
    let mut position = 0_u32;
    for directory in directories {
        let namespace = directory
            .file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        let mut files: Vec<PathBuf> = std::fs::read_dir(directory)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<Result<_, _>>()?;
        files.retain(|file| file.extension().is_some_and(|extension| extension == "sql"));
        files.sort();
        for file in files {
            position += 1;
            let name = file
                .file_name()
                .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
            std::fs::copy(
                &file,
                target.join(format!("{position:04}_{namespace}_{name}")),
            )?;
        }
    }
    Ok(())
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
            vec![
                PathBuf::from("/w/crates/storage/sqlite/migrations/kernel"),
                PathBuf::from("/w/crates/storage/sqlite/migrations/credentials"),
                PathBuf::from("/w/crates/storage/sqlite/migrations/passwordless"),
                PathBuf::from("/w/crates/storage/sqlite/migrations/two_factor"),
                PathBuf::from("/w/crates/storage/sqlite/migrations/oauth_client"),
                PathBuf::from("/w/crates/storage/sqlite/migrations/tokens"),
                PathBuf::from("/w/crates/storage/sqlite/migrations/api_keys"),
                PathBuf::from("/w/crates/storage/sqlite/migrations/organizations"),
                PathBuf::from("/w/crates/storage/sqlite/migrations/admin"),
                PathBuf::from("/w/crates/storage/sqlite/migrations/oauth_provider"),
                PathBuf::from("/w/crates/storage/sqlite/migrations/passkeys"),
            ]
        );
    }

    #[test]
    fn sto_7_join_migrations_gives_one_sequence_for_cargo_sqlx() {
        let root = std::env::temp_dir().join(format!("pqauth-join-test-{}", std::process::id()));
        let kernel = root.join("kernel");
        let feature = root.join("credentials");
        std::fs::create_dir_all(&kernel).unwrap();
        std::fs::create_dir_all(&feature).unwrap();
        std::fs::write(kernel.join("0002_tables.sql"), "b").unwrap();
        std::fs::write(kernel.join("0001_init.sql"), "a").unwrap();
        std::fs::write(feature.join("0001_init.sql"), "c").unwrap();
        let target = root.join("joined");
        join_migrations(&[kernel, feature], &target).unwrap();
        let mut names: Vec<String> = std::fs::read_dir(&target)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(
            names,
            [
                "0001_kernel_0001_init.sql",
                "0002_kernel_0002_tables.sql",
                "0003_credentials_0001_init.sql"
            ]
        );
        let text = std::fs::read_to_string(target.join("0003_credentials_0001_init.sql")).unwrap();
        assert_eq!(text, "c");
        std::fs::remove_dir_all(&root).unwrap();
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
