//! The migration runner on SQLite (STO-7, STO-14, QA-12).

use pqauth_store_sql::{Migration, MigrationDriver as _, MigrationError};
use pqauth_store_sqlite::{CheckError, MIGRATIONS, SqliteStore};
use pqauth_types::Timestamp;
use sqlx::Row as _;

use crate::support::{TestFile, memory_pool, run};

/// The committed description of the schema that the migrations make (QA-12). Each set of
/// cargo features has its own file (STO-2). `schema.txt` is the set with each feature on.
const SCHEMA_FILE: &str = if cfg!(all(feature = "credentials", feature = "passwordless")) {
    concat!(env!("CARGO_MANIFEST_DIR"), "/tests/schema.txt")
} else if cfg!(feature = "credentials") {
    concat!(env!("CARGO_MANIFEST_DIR"), "/tests/schema-credentials.txt")
} else if cfg!(feature = "passwordless") {
    concat!(env!("CARGO_MANIFEST_DIR"), "/tests/schema-passwordless.txt")
} else {
    concat!(env!("CARGO_MANIFEST_DIR"), "/tests/schema-kernel.txt")
};

async fn describe(pool: &sqlx::SqlitePool) -> String {
    let rows = sqlx::query(include_str!("../sql/schema_describe.sql"))
        .fetch_all(pool)
        .await
        .unwrap();
    rows.iter().fold(String::new(), |mut text, row| {
        text.push_str(&row.get::<String, _>("line"));
        text.push('\n');
        text
    })
}

/// Gives the first column of each row of the test statement `sql`.
async fn names(pool: &sqlx::SqlitePool, sql: &'static str) -> Vec<String> {
    sqlx::query(sql)
        .fetch_all(pool)
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect()
}

fn now() -> Timestamp {
    Timestamp::from_unix_micros(1_796_460_191_000_000).unwrap()
}

#[test]
fn sto_7_migrate_applies_each_file_on_a_new_database_and_records_it() {
    run(async {
        let store = SqliteStore::new(memory_pool().await);
        assert_eq!(store.migrate(now()).await, Ok(MIGRATIONS.len()));
        assert_eq!(store.migrate(now()).await, Ok(0));
        let applied = store.applied().await.unwrap();
        assert_eq!(applied.len(), MIGRATIONS.len());
        // The rows come back in the sequence of their namespace, not of the list.
        for migration in MIGRATIONS {
            let row = applied
                .iter()
                .find(|row| {
                    row.namespace == migration.namespace && row.version == migration.version
                })
                .unwrap();
            assert_eq!(row.checksum, migration.checksum().to_vec());
        }
    });
}

#[test]
fn sto_7_the_check_at_startup_refuses_a_new_database_and_accepts_a_migrated_one() {
    run(async {
        let store = SqliteStore::new(memory_pool().await);
        assert_eq!(
            store.check().await,
            Err(CheckError::Migration(MigrationError::Pending {
                count: MIGRATIONS.len()
            }))
        );
        store.migrate(now()).await.unwrap();
        assert_eq!(store.check().await, Ok(()));
    });
}

#[test]
fn sto_7_a_migration_that_fails_has_no_effect() {
    run(async {
        let pool = memory_pool().await;
        let store = SqliteStore::new(pool.clone());
        let broken = Migration {
            namespace: "kernel",
            // The next version of the kernel namespace. The list also has the
            // migrations of the features.
            version: u32::try_from(
                MIGRATIONS
                    .iter()
                    .filter(|m| m.namespace == "kernel")
                    .count()
                    + 1,
            )
            .unwrap(),
            sql: "CREATE TABLE pqauth_broken (x INTEGER) STRICT; SELECT * FROM pqauth_absent;",
        };
        let list: Vec<Migration> = MIGRATIONS.iter().copied().chain([broken]).collect();
        assert!(
            pqauth_store_sql::migrate(&store, &list, now())
                .await
                .is_err()
        );
        assert_eq!(store.applied().await.unwrap().len(), MIGRATIONS.len());
        let tables = sqlx::query(include_str!("../sql/tables_list.sql"))
            .fetch_all(&pool)
            .await
            .unwrap();
        assert!(
            tables
                .iter()
                .all(|row| row.get::<String, _>("name") != "pqauth_broken")
        );
        assert_eq!(store.check().await, Ok(()));
    });
}

#[test]
fn sto_14_the_check_at_startup_refuses_a_connection_without_foreign_keys() {
    let file = TestFile::new("sto_14_check");
    run(async {
        let store = SqliteStore::new(file.pool().await);
        store.migrate(now()).await.unwrap();
        assert_eq!(store.check().await, Ok(()));
        let off = sqlx::SqlitePool::connect_with(file.options().foreign_keys(false))
            .await
            .unwrap();
        assert_eq!(
            SqliteStore::new(off).check().await,
            Err(CheckError::ForeignKeys)
        );
    });
}

#[test]
fn sto_7_two_runs_at_the_same_time_on_one_new_database_apply_each_migration_one_time() {
    for _ in 0..5 {
        let file = TestFile::new("sto_7_two_runs");
        run(async {
            let first = SqliteStore::new(file.pool().await);
            let second = SqliteStore::new(file.pool().await);
            let one = tokio::spawn(async move { first.migrate(now()).await });
            let two = tokio::spawn(async move { second.migrate(now()).await });
            let (one, two) = (one.await.unwrap(), two.await.unwrap());
            assert!(one.is_ok(), "{one:?}");
            assert!(two.is_ok(), "{two:?}");
            let first = SqliteStore::new(file.pool().await);
            let applied = first.applied().await.unwrap();
            assert_eq!(applied.len(), MIGRATIONS.len());
            assert_eq!(first.check().await, Ok(()));
        });
    }
}

#[test]
fn sto_7_a_new_database_and_a_database_that_got_each_migration_in_sequence_have_the_same_schema() {
    run(async {
        let at_once = memory_pool().await;
        SqliteStore::new(at_once.clone())
            .migrate(now())
            .await
            .unwrap();
        let in_sequence = memory_pool().await;
        let second = SqliteStore::new(in_sequence.clone());
        for count in 1..=MIGRATIONS.len() {
            pqauth_store_sql::migrate(&second, &MIGRATIONS[..count], now())
                .await
                .unwrap();
        }
        let schema = describe(&at_once).await;
        assert_eq!(schema, describe(&in_sequence).await);
        // Each set of the cargo features `credentials` and `passwordless` compares its own
        // committed file (STO-2). The file is the schema with the features two-factor,
        // oauth-client, tokens, api-keys, organizations, admin, oauth-provider and passkeys
        // on. A build with one of them off has the same schema with no table of that feature.
        let two_factor = cfg!(feature = "two-factor");
        let oauth_client = cfg!(feature = "oauth-client");
        let tokens = cfg!(feature = "tokens");
        let api_keys = cfg!(feature = "api-keys");
        let organizations = cfg!(feature = "organizations");
        let admin = cfg!(feature = "admin");
        let oauth_provider = cfg!(feature = "oauth-provider");
        let passkeys = cfg!(feature = "passkeys");
        let each = two_factor && oauth_client && tokens && api_keys && organizations && admin;
        let each = each && oauth_provider && passkeys;
        if each && std::env::var_os("PQAUTH_WRITE_SCHEMA").is_some() {
            std::fs::write(SCHEMA_FILE, &schema).unwrap();
        }
        let mut committed = std::fs::read_to_string(SCHEMA_FILE).unwrap_or_default();
        if !two_factor {
            committed = without_tables(&committed, &tables_of("two_factor"));
        }
        if !oauth_client {
            committed = without_tables(&committed, &tables_of("oauth_client"));
        }
        if !tokens {
            committed = without_tables(&committed, &tables_of("tokens"));
        }
        if !api_keys {
            committed = without_tables(&committed, &tables_of("api_keys"));
        }
        if !organizations {
            committed = without_tables(&committed, &tables_of("organizations"));
        }
        if !admin {
            committed = without_tables(&committed, &tables_of("admin"));
        }
        if !oauth_provider {
            committed = without_tables(&committed, &tables_of("oauth_provider"));
        }
        if !passkeys {
            committed = without_tables(&committed, &tables_of("passkeys"));
        }
        assert_eq!(
            schema, committed,
            "the schema is not the committed file. Set PQAUTH_WRITE_SCHEMA to write it again"
        );
    });
}

#[test]
fn sto_13_each_table_is_strict() {
    run(async {
        let pool = memory_pool().await;
        SqliteStore::new(pool.clone()).migrate(now()).await.unwrap();
        let tables = names(&pool, include_str!("../sql/tables_list.sql")).await;
        assert!(tables.contains(&"pqauth_sessions".to_owned()));
        assert!(tables.contains(&"pqauth_migrations".to_owned()));
        let loose = names(&pool, include_str!("../sql/tables_not_strict.sql")).await;
        assert_eq!(loose, Vec::<String>::new());
    });
}

#[test]
fn sto_14_each_foreign_key_column_has_an_index() {
    run(async {
        let pool = memory_pool().await;
        SqliteStore::new(pool.clone()).migrate(now()).await.unwrap();
        let missing = names(&pool, include_str!("../sql/foreign_keys_without_index.sql")).await;
        assert_eq!(missing, Vec::<String>::new());
    });
}

/// Gives the names of the tables that the files of `migrations/credentials/` create.
#[cfg(not(feature = "credentials"))]
fn credentials_tables() -> Vec<String> {
    let directory = concat!(env!("CARGO_MANIFEST_DIR"), "/migrations/credentials");
    let mut tables = Vec::new();
    for file in std::fs::read_dir(directory).unwrap() {
        let text = std::fs::read_to_string(file.unwrap().path()).unwrap();
        for rest in text.split("CREATE TABLE ").skip(1) {
            let name = rest.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'));
            tables.push(name.into_iter().next().unwrap().to_owned());
        }
    }
    tables
}

#[cfg(not(feature = "credentials"))]
#[test]
fn sto_2_a_store_without_the_credentials_feature_creates_no_credentials_table() {
    run(async {
        let pool = memory_pool().await;
        SqliteStore::new(pool.clone()).migrate(now()).await.unwrap();
        let schema = describe(&pool).await;
        assert!(schema.contains("table pqauth_users "));
        let tables = credentials_tables();
        assert!(tables.contains(&"pqauth_passwords".to_owned()));
        for table in tables {
            assert!(!schema.contains(&table), "{table}");
        }
        assert!(MIGRATIONS.iter().all(|m| m.namespace != "credentials"));
    });
}

/// Records a migration of `namespace` in the database, and does not apply its file.
async fn record(pool: &sqlx::SqlitePool, namespace: &str, checksum: &[u8]) {
    sqlx::query(include_str!("../sql/migration_insert.sql"))
        .bind(namespace)
        .bind(1_i64)
        .bind(checksum)
        .bind(now().unix_micros())
        .execute(pool)
        .await
        .unwrap();
}

#[cfg(not(feature = "credentials"))]
#[test]
fn sto_2_a_database_with_a_disabled_namespace_passes_the_migration_check() {
    run(async {
        let pool = memory_pool().await;
        let store = SqliteStore::new(pool.clone());
        store.migrate(now()).await.unwrap();
        // A build with the credentials feature on applied this file earlier.
        let credentials = Migration {
            namespace: "credentials",
            version: 1,
            sql: include_str!("../../migrations/credentials/0001_init.sql"),
        };
        record(&pool, "credentials", &credentials.checksum()).await;
        assert_eq!(store.check().await, Ok(()));
        assert_eq!(store.migrate(now()).await, Ok(0));
        assert_eq!(store.check().await, Ok(()));
    });
}

#[test]
fn sto_7_a_database_with_a_namespace_that_the_crate_does_not_know_is_refused() {
    run(async {
        let pool = memory_pool().await;
        let store = SqliteStore::new(pool.clone());
        store.migrate(now()).await.unwrap();
        record(&pool, "pqauth_unknown", &[0; 32]).await;
        let unknown = MigrationError::Unknown {
            namespace: "pqauth_unknown".to_owned(),
            version: 1,
        };
        assert_eq!(
            store.check().await,
            Err(CheckError::Migration(unknown.clone()))
        );
        assert_eq!(store.migrate(now()).await, Err(unknown));
    });
}

/// Gives the names of the tables that the files of `migrations/two_factor/` create.
#[cfg(not(feature = "two-factor"))]
fn two_factor_tables() -> Vec<String> {
    tables_of("two_factor")
}

/// Gives the names of the tables that the files of `migrations/{namespace}/` create.
fn tables_of(namespace: &str) -> Vec<String> {
    let directory = format!("{}/migrations/{namespace}", env!("CARGO_MANIFEST_DIR"));
    let mut tables = Vec::new();
    for file in std::fs::read_dir(directory).unwrap() {
        let text = std::fs::read_to_string(file.unwrap().path()).unwrap();
        for rest in text.split("CREATE TABLE ").skip(1) {
            let name = rest.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'));
            tables.push(name.into_iter().next().unwrap().to_owned());
        }
    }
    tables
}

#[cfg(not(feature = "two-factor"))]
#[test]
fn sto_2_a_store_without_the_two_factor_feature_creates_no_two_factor_table() {
    run(async {
        let pool = memory_pool().await;
        SqliteStore::new(pool.clone()).migrate(now()).await.unwrap();
        let schema = describe(&pool).await;
        assert!(schema.contains("table pqauth_users "));
        let tables = two_factor_tables();
        assert!(tables.contains(&"pqauth_totp".to_owned()));
        for table in tables {
            assert!(!schema.contains(&format!("table {table} ")), "{table}");
        }
        assert!(MIGRATIONS.iter().all(|m| m.namespace != "two_factor"));
    });
}

#[cfg(not(feature = "two-factor"))]
#[test]
fn sto_2_a_database_with_the_disabled_two_factor_namespace_passes_the_migration_check() {
    run(async {
        let pool = memory_pool().await;
        let store = SqliteStore::new(pool.clone());
        store.migrate(now()).await.unwrap();
        // A build with the two-factor feature on applied this file earlier.
        let two_factor = Migration {
            namespace: "two_factor",
            version: 1,
            sql: include_str!("../../migrations/two_factor/0001_init.sql"),
        };
        record(&pool, "two_factor", &two_factor.checksum()).await;
        assert_eq!(store.check().await, Ok(()));
        assert_eq!(store.migrate(now()).await, Ok(0));
        assert_eq!(store.check().await, Ok(()));
    });
}

#[cfg(not(feature = "oauth-client"))]
#[test]
fn sto_2_a_store_without_the_oauth_client_feature_creates_no_oauth_client_table() {
    run(async {
        let pool = memory_pool().await;
        SqliteStore::new(pool.clone()).migrate(now()).await.unwrap();
        let schema = describe(&pool).await;
        assert!(schema.contains("table pqauth_users "));
        let tables = tables_of("oauth_client");
        assert!(tables.contains(&"pqauth_identities".to_owned()));
        for table in tables {
            assert!(!schema.contains(&format!("table {table} ")), "{table}");
        }
        assert!(MIGRATIONS.iter().all(|m| m.namespace != "oauth_client"));
    });
}

#[cfg(not(feature = "oauth-client"))]
#[test]
fn sto_2_a_database_with_the_disabled_oauth_client_namespace_passes_the_migration_check() {
    run(async {
        let pool = memory_pool().await;
        let store = SqliteStore::new(pool.clone());
        store.migrate(now()).await.unwrap();
        // A build with the oauth-client feature on applied this file earlier.
        let oauth_client = Migration {
            namespace: "oauth_client",
            version: 1,
            sql: include_str!("../../migrations/oauth_client/0001_init.sql"),
        };
        record(&pool, "oauth_client", &oauth_client.checksum()).await;
        assert_eq!(store.check().await, Ok(()));
        assert_eq!(store.migrate(now()).await, Ok(0));
        assert_eq!(store.check().await, Ok(()));
    });
}

#[cfg(not(feature = "tokens"))]
#[test]
fn sto_2_a_store_without_the_tokens_feature_creates_no_tokens_table() {
    run(async {
        let pool = memory_pool().await;
        SqliteStore::new(pool.clone()).migrate(now()).await.unwrap();
        let schema = describe(&pool).await;
        assert!(schema.contains("table pqauth_users "));
        let tables = tables_of("tokens");
        assert!(tables.contains(&"pqauth_signing_keys".to_owned()));
        for table in tables {
            assert!(!schema.contains(&format!("table {table} ")), "{table}");
        }
        assert!(MIGRATIONS.iter().all(|m| m.namespace != "tokens"));
    });
}

#[cfg(not(feature = "tokens"))]
#[test]
fn sto_2_a_database_with_the_disabled_tokens_namespace_passes_the_migration_check() {
    run(async {
        let pool = memory_pool().await;
        let store = SqliteStore::new(pool.clone());
        store.migrate(now()).await.unwrap();
        // A build with the tokens feature on applied this file earlier.
        let tokens = Migration {
            namespace: "tokens",
            version: 1,
            sql: include_str!("../../migrations/tokens/0001_init.sql"),
        };
        record(&pool, "tokens", &tokens.checksum()).await;
        assert_eq!(store.check().await, Ok(()));
        assert_eq!(store.migrate(now()).await, Ok(0));
        assert_eq!(store.check().await, Ok(()));
    });
}

#[cfg(not(feature = "api-keys"))]
#[test]
fn sto_2_a_store_without_the_api_keys_feature_creates_no_api_keys_table() {
    run(async {
        let pool = memory_pool().await;
        SqliteStore::new(pool.clone()).migrate(now()).await.unwrap();
        let schema = describe(&pool).await;
        assert!(schema.contains("table pqauth_users "));
        let tables = tables_of("api_keys");
        assert!(tables.contains(&"pqauth_api_keys".to_owned()));
        for table in tables {
            assert!(!schema.contains(&format!("table {table} ")), "{table}");
        }
        assert!(MIGRATIONS.iter().all(|m| m.namespace != "api_keys"));
    });
}

#[cfg(not(feature = "api-keys"))]
#[test]
fn sto_2_a_database_with_the_disabled_api_keys_namespace_passes_the_migration_check() {
    run(async {
        let pool = memory_pool().await;
        let store = SqliteStore::new(pool.clone());
        store.migrate(now()).await.unwrap();
        // A build with the feature of the API keys on applied this file earlier.
        let api_keys = Migration {
            namespace: "api_keys",
            version: 1,
            sql: include_str!("../../migrations/api_keys/0001_init.sql"),
        };
        record(&pool, "api_keys", &api_keys.checksum()).await;
        assert_eq!(store.check().await, Ok(()));
        assert_eq!(store.migrate(now()).await, Ok(0));
        assert_eq!(store.check().await, Ok(()));
    });
}

#[cfg(not(feature = "organizations"))]
#[test]
fn sto_2_a_store_without_the_organizations_feature_creates_no_organizations_table() {
    run(async {
        let pool = memory_pool().await;
        SqliteStore::new(pool.clone()).migrate(now()).await.unwrap();
        let schema = describe(&pool).await;
        assert!(schema.contains("table pqauth_users "));
        let tables = tables_of("organizations");
        assert!(tables.contains(&"pqauth_organizations".to_owned()));
        for table in tables {
            assert!(!schema.contains(&format!("table {table} ")), "{table}");
        }
        assert!(MIGRATIONS.iter().all(|m| m.namespace != "organizations"));
    });
}

#[cfg(not(feature = "organizations"))]
#[test]
fn sto_2_a_database_with_the_disabled_organizations_namespace_passes_the_migration_check() {
    run(async {
        let pool = memory_pool().await;
        let store = SqliteStore::new(pool.clone());
        store.migrate(now()).await.unwrap();
        // A build with the organizations feature on applied this file earlier.
        let organizations = Migration {
            namespace: "organizations",
            version: 1,
            sql: include_str!("../../migrations/organizations/0001_init.sql"),
        };
        record(&pool, "organizations", &organizations.checksum()).await;
        assert_eq!(store.check().await, Ok(()));
        assert_eq!(store.migrate(now()).await, Ok(0));
        assert_eq!(store.check().await, Ok(()));
    });
}

#[cfg(not(feature = "admin"))]
#[test]
fn sto_2_a_store_without_the_admin_feature_creates_no_admin_table() {
    run(async {
        let pool = memory_pool().await;
        SqliteStore::new(pool.clone()).migrate(now()).await.unwrap();
        let schema = describe(&pool).await;
        assert!(schema.contains("table pqauth_users "));
        let tables = tables_of("admin");
        assert!(tables.contains(&"pqauth_bans".to_owned()));
        for table in tables {
            assert!(!schema.contains(&format!("table {table} ")), "{table}");
        }
        assert!(MIGRATIONS.iter().all(|m| m.namespace != "admin"));
    });
}

#[cfg(not(feature = "admin"))]
#[test]
fn sto_2_a_database_with_the_disabled_admin_namespace_passes_the_migration_check() {
    run(async {
        let pool = memory_pool().await;
        let store = SqliteStore::new(pool.clone());
        store.migrate(now()).await.unwrap();
        // A build with the admin feature on applied this file earlier.
        let admin = Migration {
            namespace: "admin",
            version: 1,
            sql: include_str!("../../migrations/admin/0001_init.sql"),
        };
        record(&pool, "admin", &admin.checksum()).await;
        assert_eq!(store.check().await, Ok(()));
        assert_eq!(store.migrate(now()).await, Ok(0));
        assert_eq!(store.check().await, Ok(()));
    });
}

#[cfg(not(feature = "oauth-provider"))]
#[test]
fn sto_2_a_store_without_the_oauth_provider_feature_creates_no_table_of_it() {
    run(async {
        let pool = memory_pool().await;
        SqliteStore::new(pool.clone()).migrate(now()).await.unwrap();
        let schema = describe(&pool).await;
        assert!(schema.contains("table pqauth_users "));
        let tables = tables_of("oauth_provider");
        assert!(tables.contains(&"pqauth_oauth_clients".to_owned()));
        for table in tables {
            assert!(!schema.contains(&format!("table {table} ")), "{table}");
        }
        assert!(MIGRATIONS.iter().all(|m| m.namespace != "oauth_provider"));
    });
}

#[cfg(not(feature = "oauth-provider"))]
#[test]
fn sto_2_a_database_with_the_disabled_oauth_provider_namespace_passes_the_migration_check() {
    run(async {
        let pool = memory_pool().await;
        let store = SqliteStore::new(pool.clone());
        store.migrate(now()).await.unwrap();
        // A build with the oauth-provider feature on applied this file earlier.
        let provider = Migration {
            namespace: "oauth_provider",
            version: 1,
            sql: include_str!("../../migrations/oauth_provider/0001_init.sql"),
        };
        record(&pool, "oauth_provider", &provider.checksum()).await;
        assert_eq!(store.check().await, Ok(()));
        assert_eq!(store.migrate(now()).await, Ok(0));
        assert_eq!(store.check().await, Ok(()));
    });
}

#[cfg(not(feature = "passkeys"))]
#[test]
fn sto_2_a_store_without_the_passkeys_feature_creates_no_passkeys_table() {
    run(async {
        let pool = memory_pool().await;
        SqliteStore::new(pool.clone()).migrate(now()).await.unwrap();
        let schema = describe(&pool).await;
        assert!(schema.contains("table pqauth_users "));
        let tables = tables_of("passkeys");
        assert!(tables.contains(&"pqauth_passkeys".to_owned()));
        for table in tables {
            assert!(!schema.contains(&format!("table {table} ")), "{table}");
        }
        assert!(MIGRATIONS.iter().all(|m| m.namespace != "passkeys"));
    });
}

#[cfg(not(feature = "passkeys"))]
#[test]
fn sto_2_a_database_with_the_disabled_passkeys_namespace_passes_the_migration_check() {
    run(async {
        let pool = memory_pool().await;
        let store = SqliteStore::new(pool.clone());
        store.migrate(now()).await.unwrap();
        // A build with the passkeys feature on applied this file earlier.
        let passkeys = Migration {
            namespace: "passkeys",
            version: 1,
            sql: include_str!("../../migrations/passkeys/0001_init.sql"),
        };
        record(&pool, "passkeys", &passkeys.checksum()).await;
        assert_eq!(store.check().await, Ok(()));
        assert_eq!(store.migrate(now()).await, Ok(0));
        assert_eq!(store.check().await, Ok(()));
    });
}

/// Removes from the schema text `schema` each table and each index of one of the tables
/// `tables`. An item starts at a line that does not start with a space or `)`.
fn without_tables(schema: &str, tables: &[String]) -> String {
    let mut items: Vec<String> = Vec::new();
    for line in schema.lines() {
        match items.last_mut() {
            Some(item) if line.starts_with(' ') || line.starts_with(')') => {
                item.push_str(line);
                item.push('\n');
            }
            _ => items.push(format!("{line}\n")),
        }
    }
    let of_table = |item: &str| {
        tables.iter().any(|table| {
            item.starts_with(&format!("table {table} "))
                || item.starts_with(&format!("index sqlite_autoindex_{table}_"))
                || (item.starts_with("index ") && item.contains(&format!("ON {table} (")))
        })
    };
    items.into_iter().filter(|item| !of_table(item)).collect()
}
