//! The migration files of the SQLite store, and the text of `auth migrate --plan` (STO-7, STO-17).
//!
//! The D1 store runs the same files (STO-18). Thus this module has no sqlx type, and it compiles
//! for `wasm32`.

use pqauth_store_sql::Migration;
use pqauth_types::Timestamp;

/// The statement that creates `pqauth_migrations`. The runner and the plan use it (STO-7).
pub const MIGRATIONS_PREPARE: &str = include_str!("../sql/runner/migrations_prepare.sql");

/// The statement that records one migration. The runner and the plan use it (STO-7).
pub const MIGRATION_RECORD: &str = include_str!("../sql/runner/migration_record.sql");

/// The statement that gives the rows of `pqauth_migrations` (STO-7).
pub const MIGRATIONS_APPLIED: &str = include_str!("../sql/runner/migrations_applied.sql");

/// The statement that gives the checksum of one applied migration (STO-7).
pub const MIGRATION_FIND: &str = include_str!("../sql/runner/migration_find.sql");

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
pub(crate) const FEATURE_NAMESPACES: &[&str] = &[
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
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn disabled(namespace: &str) -> bool {
    disabled_in(MIGRATIONS, namespace)
}

/// Gives `true` if this crate knows the feature namespace `namespace`, but `migrations` has no file
/// of it (STO-2, STO-7).
#[must_use]
pub fn disabled_in(migrations: &[Migration], namespace: &str) -> bool {
    FEATURE_NAMESPACES.contains(&namespace) && migrations.iter().all(|m| m.namespace != namespace)
}

/// Adds the statement `file` to `script`, with each `?` replaced by the next value of
/// `literals` (PLT-3). The comment lines of the file stay out.
fn push_statement(script: &mut String, file: &str, literals: &[String]) {
    let code: Vec<&str> = file
        .lines()
        .filter(|line| !line.trim_start().starts_with("--"))
        .collect();
    let code = code.join("\n");
    let mut parts = code.trim().trim_end_matches(';').split('?');
    if let Some(first) = parts.next() {
        script.push_str(first);
    }
    for (part, literal) in parts.zip(literals) {
        script.push_str(literal);
        script.push_str(part);
    }
    script.push_str(";\n");
}

/// Gives the SQLite literal of a text value.
fn text_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

/// Gives the SQLite literal of a BLOB value.
fn blob_literal(value: &[u8]) -> String {
    use core::fmt::Write as _;
    let mut literal = String::from("X'");
    for byte in value {
        let _ = write!(literal, "{byte:02x}");
    }
    literal.push('\'');
    literal
}

/// Gives the text of the statements that apply `pending` with the time `applied_at` (PLT-3, STO-7).
///
/// `transaction` has the statements that start and end the transaction of each step. D1 refuses
/// them (STO-13). Thus the text of the D1 store has no transaction.
#[must_use]
pub fn plan_text(
    pending: &[&Migration],
    applied_at: Timestamp,
    transaction: Option<[&str; 2]>,
) -> String {
    let mut script = String::from("-- pqauth migrations table\n");
    if let Some([begin, _]) = transaction {
        push_statement(&mut script, begin, &[]);
    }
    push_statement(&mut script, MIGRATIONS_PREPARE, &[]);
    if let Some([_, commit]) = transaction {
        push_statement(&mut script, commit, &[]);
    }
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
        if let Some([begin, _]) = transaction {
            push_statement(&mut script, begin, &[]);
        }
        script.push_str(migration.sql);
        if !migration.sql.ends_with('\n') {
            script.push('\n');
        }
        let literals = [
            text_literal(namespace),
            version.to_string(),
            blob_literal(&migration.checksum()),
            applied_at.unix_micros().to_string(),
        ];
        push_statement(&mut script, MIGRATION_RECORD, &literals);
        if let Some([_, commit]) = transaction {
            push_statement(&mut script, commit, &[]);
        }
    }
    script
}
