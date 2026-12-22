//! The driver of the migration runner on SQLite (STO-7, STO-14). The module `migrations` has the
//! files.
//!
//! The runner sends each file with the runtime API of sqlx. A checked macro cannot
//! examine a statement before its tables exist (STO-7).

use core::fmt;

use pqauth_core::ports::BoxFuture;
use pqauth_core::store::StoreError;
use pqauth_store_sql::{Applied, Migration, MigrationDriver, MigrationError};
use pqauth_types::Timestamp;
use sqlx::Row as _;

use crate::error::store_error;
use crate::migrations::{
    MIGRATION_FIND, MIGRATION_RECORD, MIGRATIONS, MIGRATIONS_APPLIED, MIGRATIONS_PREPARE, disabled,
    plan_text,
};
use crate::store::{SqliteStore, TRANSACTION_BEGIN};

/// The start of the SQLite message for a table that does not exist.
const NO_SUCH_TABLE: &str = "no such table";

/// The store cannot serve requests (STO-7, STO-14).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CheckError {
    /// The connection does not enforce foreign keys (STO-14).
    ForeignKeys,
    /// The applied migrations do not agree with the embedded migrations (STO-7).
    Migration(MigrationError),
}

impl fmt::Display for CheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ForeignKeys => f.write_str(
                "the connection does not enforce foreign keys: set PRAGMA foreign_keys = ON",
            ),
            Self::Migration(error) => fmt::Display::fmt(error, f),
        }
    }
}

impl std::error::Error for CheckError {}

impl SqliteStore {
    /// Applies each migration that the database did not get (STO-7).
    ///
    /// `now` comes from the clock port.
    ///
    /// # Errors
    ///
    /// Each error of [`pqauth_store_sql::migrate`].
    pub async fn migrate(&self, now: Timestamp) -> Result<usize, MigrationError> {
        pqauth_store_sql::migrate(self, MIGRATIONS, now).await
    }

    /// The check at startup (STO-7, STO-14). It writes nothing.
    ///
    /// # Errors
    ///
    /// [`CheckError::ForeignKeys`] if the connection does not enforce foreign keys.
    /// [`CheckError::Migration`] if the schema is older than the embedded migrations,
    /// or does not agree with them.
    pub async fn check(&self) -> Result<(), CheckError> {
        let enforced: i64 = sqlx::query_scalar(include_str!("../sql/runner/foreign_keys_read.sql"))
            .fetch_one(&self.pool)
            .await
            .map_err(|e| CheckError::Migration(store_error(&e).into()))?;
        if enforced != 1 {
            return Err(CheckError::ForeignKeys);
        }
        pqauth_store_sql::check(self, MIGRATIONS)
            .await
            .map_err(CheckError::Migration)
    }

    async fn prepare_table(&self) -> Result<(), sqlx::Error> {
        let mut transaction = self.begin().await?;
        sqlx::query(MIGRATIONS_PREPARE)
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await
    }

    async fn applied_rows(&self) -> Result<Vec<Applied>, sqlx::Error> {
        let rows = sqlx::query(MIGRATIONS_APPLIED).fetch_all(&self.pool).await;
        let rows = match rows {
            Err(sqlx::Error::Database(error)) if error.message().starts_with(NO_SUCH_TABLE) => {
                return Ok(Vec::new());
            }
            rows => rows?,
        };
        rows.iter()
            .map(|row| {
                let version: i64 = row.try_get("version")?;
                Ok(Applied {
                    namespace: row.try_get("namespace")?,
                    version: u32::try_from(version)
                        .map_err(|error| sqlx::Error::Decode(Box::new(error)))?,
                    checksum: row.try_get("checksum")?,
                })
            })
            .filter(|row| !row.as_ref().is_ok_and(|r| disabled(&r.namespace)))
            .collect()
    }

    async fn apply_one(
        &self,
        migration: &Migration,
        applied_at: Timestamp,
    ) -> Result<(), sqlx::Error> {
        let version = i64::from(migration.version);
        // BEGIN IMMEDIATE holds the write lock until the end. Thus two runs on one
        // database do one step at a time (STO-7).
        let mut transaction = self.begin().await?;
        // A different run can apply the migration after this run read the applied list.
        let found: Option<Vec<u8>> = sqlx::query_scalar(MIGRATION_FIND)
            .bind(migration.namespace)
            .bind(version)
            .fetch_optional(&mut *transaction)
            .await?;
        if found.as_deref() == Some(migration.checksum().as_slice()) {
            return transaction.commit().await;
        }
        sqlx::raw_sql(migration.sql)
            .execute(&mut *transaction)
            .await?;
        sqlx::query(MIGRATION_RECORD)
            .bind(migration.namespace)
            .bind(version)
            .bind(migration.checksum().as_slice())
            .bind(applied_at.unix_micros())
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await
    }
}

impl MigrationDriver for SqliteStore {
    fn prepare(&self) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async move { self.prepare_table().await.map_err(|e| store_error(&e)) })
    }

    fn applied(&self) -> BoxFuture<'_, Result<Vec<Applied>, StoreError>> {
        Box::pin(async move { self.applied_rows().await.map_err(|e| store_error(&e)) })
    }

    fn apply<'a>(
        &'a self,
        migration: &'a Migration,
        applied_at: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            self.apply_one(migration, applied_at)
                .await
                .map_err(|e| store_error(&e))
        })
    }

    /// The same statements as [`MigrationDriver::prepare`] and [`MigrationDriver::apply`].
    /// The plan does not read the row of a migration that a different run applied.
    fn plan_script(&self, pending: &[&Migration], applied_at: Timestamp) -> String {
        let commit = include_str!("../sql/runner/plan_commit.sql");
        plan_text(pending, applied_at, Some([TRANSACTION_BEGIN, commit]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::FEATURE_NAMESPACES;
    use std::path::Path;

    fn hex(bytes: &[u8]) -> String {
        use core::fmt::Write as _;
        bytes.iter().fold(String::new(), |mut text, byte| {
            write!(text, "{byte:02x}").unwrap();
            text
        })
    }

    /// The namespaces of the enabled cargo features, in the sequence of the list (STO-2).
    const NAMESPACES: &[&str] = &[
        "kernel",
        #[cfg(feature = "credentials")]
        "credentials",
        #[cfg(feature = "passwordless")]
        "passwordless",
        #[cfg(feature = "two-factor")]
        "two_factor",
        #[cfg(feature = "oauth-client")]
        "oauth_client",
        #[cfg(feature = "tokens")]
        "tokens",
        #[cfg(feature = "api-keys")]
        "api_keys",
        #[cfg(feature = "organizations")]
        "organizations",
        #[cfg(feature = "admin")]
        "admin",
        #[cfg(feature = "oauth-provider")]
        "oauth_provider",
        #[cfg(feature = "passkeys")]
        "passkeys",
    ];

    #[test]
    fn sto_7_each_migration_file_has_the_checksum_of_the_committed_list() {
        let committed: Vec<String> = include_str!("../migrations/checksums.txt")
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .filter(|line| {
                NAMESPACES
                    .iter()
                    .any(|n| line.starts_with(&format!("{n} ")))
            })
            .map(str::to_owned)
            .collect();
        let embedded: Vec<String> = MIGRATIONS
            .iter()
            .map(|m| format!("{} {} {}", m.namespace, m.version, hex(&m.checksum())))
            .collect();
        assert_eq!(embedded, committed);
    }

    #[test]
    fn sto_2_the_crate_knows_the_namespace_of_each_migrations_directory() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
        let mut found: Vec<String> = std::fs::read_dir(root)
            .unwrap()
            .map(|entry| entry.unwrap())
            .filter(|entry| entry.path().is_dir())
            .map(|entry| entry.file_name().into_string().unwrap())
            .filter(|name| name != "kernel")
            .collect();
        found.sort();
        let mut known: Vec<String> = FEATURE_NAMESPACES.iter().map(|&n| n.to_owned()).collect();
        known.sort();
        assert_eq!(found, known);
        assert!(!disabled("kernel"));
        assert!(!disabled("pqauth_unknown"));
        assert_eq!(disabled("credentials"), !cfg!(feature = "credentials"));
        assert_eq!(disabled("passwordless"), !cfg!(feature = "passwordless"));
        assert_eq!(disabled("two_factor"), !cfg!(feature = "two-factor"));
        assert_eq!(disabled("oauth_client"), !cfg!(feature = "oauth-client"));
        assert_eq!(disabled("tokens"), !cfg!(feature = "tokens"));
        assert_eq!(disabled("api_keys"), !cfg!(feature = "api-keys"));
        assert_eq!(disabled("organizations"), !cfg!(feature = "organizations"));
        assert_eq!(disabled("admin"), !cfg!(feature = "admin"));
        assert_eq!(
            disabled("oauth_provider"),
            !cfg!(feature = "oauth-provider")
        );
        assert_eq!(disabled("passkeys"), !cfg!(feature = "passkeys"));
    }

    #[test]
    fn sto_7_a_changed_migration_file_fails_the_checksum_test() {
        let changed = Migration {
            sql: "CREATE TABLE pqauth_counters (key TEXT PRIMARY KEY) STRICT;",
            ..MIGRATIONS[0]
        };
        let line = format!("kernel 1 {}", hex(&changed.checksum()));
        assert!(!include_str!("../migrations/checksums.txt").contains(&line));
    }

    #[test]
    fn sto_17_the_list_has_each_file_of_the_migrations_directory_in_sequence() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
        let mut found = Vec::new();
        for &namespace in NAMESPACES {
            let mut files: Vec<String> = std::fs::read_dir(root.join(namespace))
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .filter(|name| Path::new(name).extension().is_some_and(|ext| ext == "sql"))
                .collect();
            files.sort();
            for (index, file) in files.iter().enumerate() {
                let version = u32::try_from(index + 1).unwrap();
                assert!(file.starts_with(&format!("{version:04}_")), "{file}");
                let text = std::fs::read_to_string(root.join(namespace).join(file)).unwrap();
                found.push((namespace, version, text));
            }
        }
        let embedded: Vec<_> = MIGRATIONS
            .iter()
            .map(|m| (m.namespace, m.version, m.sql.to_owned()))
            .collect();
        assert_eq!(embedded, found);
    }

    /// Gives the names of the tables that the `CREATE TABLE` statements of `sql` make.
    fn created_tables(sql: &str) -> Vec<String> {
        let lower = sql.to_lowercase();
        lower
            .split("create table ")
            .skip(1)
            .filter_map(|rest| {
                let rest = rest.trim_start().trim_start_matches("if not exists ");
                rest.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .next()
                    .map(str::to_owned)
            })
            .collect()
    }

    /// Gives `true` if `sql` alters or drops one of `tables`.
    fn changes_a_table(sql: &str, tables: &[String]) -> bool {
        let lower = sql.to_lowercase();
        tables.iter().any(|table| {
            [
                "alter table ",
                "alter table if exists ",
                "drop table ",
                "drop table if exists ",
            ]
            .iter()
            .any(|verb| {
                lower.contains(&format!("{verb}{table} "))
                    || lower.contains(&format!("{verb}{table};"))
            })
        })
    }

    #[test]
    fn sto_6_a_feature_migration_never_changes_a_kernel_table() {
        let kernel: Vec<String> = MIGRATIONS
            .iter()
            .filter(|m| m.namespace == "kernel")
            .flat_map(|m| created_tables(m.sql))
            .collect();
        assert!(kernel.contains(&"pqauth_counters".to_owned()));
        // The check finds a change. Thus it can fail.
        assert!(changes_a_table(
            "ALTER TABLE pqauth_counters ADD COLUMN x INTEGER;",
            &kernel
        ));
        assert!(!changes_a_table(
            "CREATE TABLE pqauth_passwords (x INTEGER) STRICT;",
            &kernel
        ));
        for migration in MIGRATIONS.iter().filter(|m| m.namespace != "kernel") {
            assert!(
                !changes_a_table(migration.sql, &kernel),
                "{} {}",
                migration.namespace,
                migration.version
            );
        }
    }
}
