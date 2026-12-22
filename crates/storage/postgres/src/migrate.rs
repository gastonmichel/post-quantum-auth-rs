//! The migration files of the Postgres store and the driver of the runner (STO-7, STO-16).
//!
//! The runner sends each file with the runtime API of sqlx. A checked macro cannot
//! examine a statement before its tables exist (STO-7).

use core::fmt;

use pqauth_core::ports::BoxFuture;
use pqauth_core::store::StoreError;
use pqauth_store_sql::{Applied, Migration, MigrationDriver, MigrationError};
use pqauth_types::Timestamp;
use sqlx::{Postgres, Row as _, Transaction};

use crate::error::store_error;
use crate::store::PgStore;

/// The migration files of this crate, in the sequence of application (STO-7, STO-17).
pub const MIGRATIONS: &[Migration] = &[
    Migration {
        namespace: "kernel",
        version: 1,
        sql: include_str!("../migrations/kernel/0001_init.sql"),
    },
    Migration {
        namespace: "kernel",
        version: 2,
        sql: include_str!("../migrations/kernel/0002_kernel_tables.sql"),
    },
    #[cfg(feature = "credentials")]
    Migration {
        namespace: "credentials",
        version: 1,
        sql: include_str!("../migrations/credentials/0001_init.sql"),
    },
    #[cfg(feature = "passwordless")]
    Migration {
        namespace: "passwordless",
        version: 1,
        sql: include_str!("../migrations/passwordless/0001_init.sql"),
    },
    #[cfg(feature = "two-factor")]
    Migration {
        namespace: "two_factor",
        version: 1,
        sql: include_str!("../migrations/two_factor/0001_init.sql"),
    },
    #[cfg(feature = "oauth-client")]
    Migration {
        namespace: "oauth_client",
        version: 1,
        sql: include_str!("../migrations/oauth_client/0001_init.sql"),
    },
    #[cfg(feature = "tokens")]
    Migration {
        namespace: "tokens",
        version: 1,
        sql: include_str!("../migrations/tokens/0001_init.sql"),
    },
    #[cfg(feature = "api-keys")]
    Migration {
        namespace: "api_keys",
        version: 1,
        sql: include_str!("../migrations/api_keys/0001_init.sql"),
    },
    #[cfg(feature = "organizations")]
    Migration {
        namespace: "organizations",
        version: 1,
        sql: include_str!("../migrations/organizations/0001_init.sql"),
    },
    #[cfg(feature = "admin")]
    Migration {
        namespace: "admin",
        version: 1,
        sql: include_str!("../migrations/admin/0001_init.sql"),
    },
    #[cfg(feature = "oauth-provider")]
    Migration {
        namespace: "oauth_provider",
        version: 1,
        sql: include_str!("../migrations/oauth_provider/0001_init.sql"),
    },
    #[cfg(feature = "passkeys")]
    Migration {
        namespace: "passkeys",
        version: 1,
        sql: include_str!("../migrations/passkeys/0001_init.sql"),
    },
];

/// The namespace of each feature of this crate, also when its cargo feature is off (STO-2, STO-7).
const FEATURE_NAMESPACES: &[&str] = &[
    "credentials",
    "passwordless",
    "two_factor",
    "oauth_client",
    "tokens",
    "api_keys",
    "organizations",
    "admin",
    "oauth_provider",
    "passkeys",
];

/// Gives `true` if this crate knows `namespace` but its cargo feature is off. The runner
/// ignores the recorded migrations of such a namespace (STO-2, STO-7).
fn disabled(namespace: &str) -> bool {
    FEATURE_NAMESPACES.contains(&namespace) && MIGRATIONS.iter().all(|m| m.namespace != namespace)
}

/// The statement that sets the search path of a transaction. The runner and the plan use
/// it (STO-16).
const SEARCH_PATH_SET_LOCAL: &str = include_str!("../sql/runner/search_path_set_local.sql");

/// The statement that creates the schema of the setting if it does not exist. The runner
/// and the plan use it (STO-16).
const SCHEMA_CREATE: &str = include_str!("../sql/runner/schema_create.sql");

/// The statement that waits for the lock of the runner. The runner and the plan use it
/// (STO-7).
const MIGRATIONS_LOCK: &str = include_str!("../sql/runner/migrations_lock.sql");

/// The statement that creates `pqauth_migrations`. The runner and the plan use it (STO-7).
const MIGRATIONS_PREPARE: &str = include_str!("../sql/runner/migrations_prepare.sql");

/// The statement that records one migration. The runner and the plan use it (STO-7).
const MIGRATION_RECORD: &str = include_str!("../sql/runner/migration_record.sql");

/// The SQLSTATE of an unknown table.
const UNDEFINED_TABLE: &str = "42P01";

/// The store cannot serve requests (STO-7, STO-16).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CheckError {
    /// The search path of the connection finds `pqauth_migrations` in a different
    /// schema, or does not find it (STO-16).
    Schema {
        /// The schema of the setting.
        expected: String,
        /// The schema that the connection found, if it found the table.
        found: Option<String>,
    },
    /// The applied migrations do not agree with the embedded migrations (STO-7).
    Migration(MigrationError),
}

impl fmt::Display for CheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Schema { expected, found } => write!(
                f,
                "the connection finds pqauth_migrations in the schema {found:?}, not in {expected}"
            ),
            Self::Migration(error) => fmt::Display::fmt(error, f),
        }
    }
}

impl std::error::Error for CheckError {}

impl PgStore {
    /// Applies each migration that the database did not get (STO-7).
    ///
    /// `now` comes from the clock port. With a schema setting, each transaction of
    /// the runner sets the search path to the schema only for itself (STO-16).
    /// The first transaction creates the schema if it does not exist. For this step, the
    /// role must have the permission to create a schema. When the schema exists, the
    /// runner does not create it, and the role does not have to have this permission.
    ///
    /// # Errors
    ///
    /// Each error of [`pqauth_store_sql::migrate`].
    pub async fn migrate(&self, now: Timestamp) -> Result<usize, MigrationError> {
        pqauth_store_sql::migrate(self, MIGRATIONS, now).await
    }

    /// The check at startup (STO-7, STO-16). It writes nothing.
    ///
    /// # Errors
    ///
    /// [`CheckError::Schema`] if a schema is set and the connection finds the tables in
    /// a different schema. [`CheckError::Migration`] if the schema is older than the
    /// embedded migrations, or does not agree with them.
    pub async fn check(&self) -> Result<(), CheckError> {
        if let Some(expected) = &self.schema {
            let found = sqlx::query(include_str!("../sql/runner/migrations_schema.sql"))
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| CheckError::Migration(store_error(&e).into()))?
                .map(|row| row.try_get::<String, _>("schema"))
                .transpose()
                .map_err(|e| CheckError::Migration(store_error(&e).into()))?;
            if found.as_deref() != Some(expected) {
                return Err(CheckError::Schema {
                    expected: expected.clone(),
                    found,
                });
            }
        }
        pqauth_store_sql::check(self, MIGRATIONS)
            .await
            .map_err(CheckError::Migration)
    }

    /// Starts a transaction. With a schema setting, the search path of the
    /// transaction is the schema (SET LOCAL, STO-16). If `create_schema` is `true`, the
    /// transaction first creates the schema if it does not exist, as the plan does. When
    /// the schema exists, the runner does not send the statement. Thus a role with no
    /// permission to create a schema can use it.
    async fn runner_transaction(
        &self,
        create_schema: bool,
    ) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
        let mut transaction = self.pool.begin().await?;
        if let Some(schema) = &self.schema {
            let exists = if create_schema {
                sqlx::query_scalar(include_str!("../sql/runner/schema_exists.sql"))
                    .bind(schema)
                    .fetch_one(&mut *transaction)
                    .await?
            } else {
                true
            };
            if !exists {
                let mut create = String::new();
                push_statement(&mut create, SCHEMA_CREATE, &[format!("\"{schema}\"")]);
                // The schema name has only lower-case letters, digits and underscores (STO-16).
                sqlx::raw_sql(sqlx::AssertSqlSafe(create))
                    .execute(&mut *transaction)
                    .await?;
            }
            sqlx::query(SEARCH_PATH_SET_LOCAL)
                .bind(format!("\"{schema}\""))
                .execute(&mut *transaction)
                .await?;
        }
        Ok(transaction)
    }

    /// Waits for the lock of the runner. The transaction keeps the lock until it ends.
    /// Thus two runs on one database do one step at a time (STO-7).
    async fn lock(transaction: &mut Transaction<'static, Postgres>) -> Result<(), sqlx::Error> {
        sqlx::query(MIGRATIONS_LOCK)
            .execute(&mut **transaction)
            .await
            .map(|_| ())
    }

    async fn prepare_table(&self) -> Result<(), sqlx::Error> {
        let mut transaction = self.runner_transaction(true).await?;
        Self::lock(&mut transaction).await?;
        sqlx::query(MIGRATIONS_PREPARE)
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await
    }

    async fn applied_rows(&self) -> Result<Vec<Applied>, sqlx::Error> {
        let mut transaction = self.runner_transaction(false).await?;
        let rows = sqlx::query(include_str!("../sql/runner/migrations_applied.sql"))
            .fetch_all(&mut *transaction)
            .await;
        let rows = match rows {
            Err(sqlx::Error::Database(error))
                if error.code().as_deref() == Some(UNDEFINED_TABLE) =>
            {
                return Ok(Vec::new());
            }
            rows => rows?,
        };
        rows.iter()
            .map(|row| {
                let version: i32 = row.try_get("version")?;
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
        let version = i32::try_from(migration.version)
            .map_err(|error| sqlx::Error::Encode(Box::new(error)))?;
        let applied_at = crate::offset_date_time(applied_at.unix_micros())?;
        let mut transaction = self.runner_transaction(false).await?;
        Self::lock(&mut transaction).await?;
        // A different run can apply the migration after this run read the applied list.
        let found: Option<Vec<u8>> =
            sqlx::query_scalar(include_str!("../sql/runner/migration_find.sql"))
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
            .bind(applied_at)
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await
    }
}

/// Adds the statement `file` to `script`, with each `$n` replaced by the value `n` of
/// `literals` (PLT-3). The comment lines of the file stay out.
fn push_statement(script: &mut String, file: &str, literals: &[String]) {
    let code: Vec<&str> = file
        .lines()
        .filter(|line| !line.trim_start().starts_with("--"))
        .collect();
    let mut code = code.join("\n");
    // The highest number first. Thus $1 does not replace the start of $10.
    for (index, literal) in literals.iter().enumerate().rev() {
        code = code.replace(&format!("${}", index + 1), literal);
    }
    script.push_str(code.trim().trim_end_matches(';'));
    script.push_str(";\n");
}

/// Gives the Postgres literal of a text value.
fn text_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

/// Gives the Postgres literal of a bytea value.
fn bytea_literal(value: &[u8]) -> String {
    use core::fmt::Write as _;
    let mut literal = String::from("'\\x");
    for byte in value {
        let _ = write!(literal, "{byte:02x}");
    }
    literal.push('\'');
    literal
}

impl PgStore {
    /// Adds the start of one transaction of the runner to `script` (PLT-3, STO-16).
    fn push_plan_begin(&self, script: &mut String, create_schema: bool) {
        push_statement(script, include_str!("../sql/runner/plan_begin.sql"), &[]);
        if let Some(schema) = &self.schema {
            if create_schema {
                push_statement(script, SCHEMA_CREATE, &[format!("\"{schema}\"")]);
            }
            let search_path = text_literal(&format!("\"{schema}\""));
            push_statement(script, SEARCH_PATH_SET_LOCAL, &[search_path]);
        }
        push_statement(script, MIGRATIONS_LOCK, &[]);
    }
}

impl MigrationDriver for PgStore {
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
    /// With a schema setting, the first transaction also creates the schema if it does not
    /// exist (STO-16). The plan does not read the row of a migration that a different run
    /// applied.
    fn plan_script(&self, pending: &[&Migration], applied_at: Timestamp) -> String {
        let commit = include_str!("../sql/runner/plan_commit.sql");
        let mut script = String::from("-- pqauth migrations table\n");
        self.push_plan_begin(&mut script, true);
        push_statement(&mut script, MIGRATIONS_PREPARE, &[]);
        push_statement(&mut script, commit, &[]);
        for migration in pending {
            let namespace = migration.namespace;
            let version = migration.version;
            let header = [
                "-- pqauth migration ",
                namespace,
                " ",
                &version.to_string(),
                "\n",
            ];
            script.push_str(&header.concat());
            self.push_plan_begin(&mut script, false);
            script.push_str(migration.sql);
            if !migration.sql.ends_with('\n') {
                script.push('\n');
            }
            let literals = [
                text_literal(namespace),
                version.to_string(),
                bytea_literal(&migration.checksum()),
                text_literal(&applied_at.to_string()),
            ];
            push_statement(&mut script, MIGRATION_RECORD, &literals);
            push_statement(&mut script, commit, &[]);
        }
        script
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
            sql: "CREATE TABLE pqauth_counters (key text PRIMARY KEY);",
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
    /// An `UNLOGGED` table is also a table (STO-8).
    fn created_tables(sql: &str) -> Vec<String> {
        let lower = sql
            .to_lowercase()
            .replace("create unlogged table ", "create table ");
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
            "ALTER TABLE pqauth_counters ADD COLUMN x int;",
            &kernel
        ));
        assert!(!changes_a_table(
            "CREATE TABLE pqauth_passwords (x int);",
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
