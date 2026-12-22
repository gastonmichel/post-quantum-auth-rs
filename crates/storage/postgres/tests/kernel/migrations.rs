//! The migration runner on Postgres (STO-7, STO-16, QA-12).

use pqauth_store_postgres::{CheckError, MIGRATIONS, PgStore};
use pqauth_store_sql::{Migration, MigrationDriver as _, MigrationError};
use pqauth_types::Timestamp;
use sqlx::{Executor as _, PgPool, Row as _};

use crate::support::{TestDatabase, TestRole, run};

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

fn now() -> Timestamp {
    Timestamp::from_unix_micros(1_796_460_191_000_000).unwrap()
}

async fn describe(pool: &PgPool, schema: &str) -> String {
    let rows = sqlx::query(include_str!("../sql/schema_describe.sql"))
        .bind(schema)
        .fetch_all(pool)
        .await
        .unwrap();
    rows.iter().fold(String::new(), |mut text, row| {
        text.push_str(&row.get::<String, _>("line"));
        text.push('\n');
        text
    })
}

#[test]
fn sto_7_migrate_applies_each_file_on_a_new_database_and_records_it() {
    let database = TestDatabase::empty("sto_7_migrate");
    run(async {
        let store = PgStore::new(database.pool().await);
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
    let database = TestDatabase::empty("sto_7_check");
    run(async {
        let store = PgStore::new(database.pool().await);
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
fn sto_7_a_new_database_and_a_database_that_got_each_migration_in_sequence_have_the_same_schema() {
    let at_once = TestDatabase::empty("sto_7_at_once");
    let in_sequence = TestDatabase::empty("sto_7_in_sequence");
    run(async {
        let first = PgStore::new(at_once.pool().await);
        first.migrate(now()).await.unwrap();
        let second = PgStore::new(in_sequence.pool().await);
        for count in 1..=MIGRATIONS.len() {
            pqauth_store_sql::migrate(&second, &MIGRATIONS[..count], now())
                .await
                .unwrap();
        }
        let schema = describe(&at_once.pool().await, "public").await;
        assert_eq!(schema, describe(&in_sequence.pool().await, "public").await);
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
fn sto_7_a_migration_that_fails_has_no_effect() {
    let database = TestDatabase::empty("sto_7_fails");
    run(async {
        let store = PgStore::new(database.pool().await);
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
            sql: "CREATE TABLE pqauth_broken (x integer); SELECT 1 / 0;",
        };
        let list: Vec<Migration> = MIGRATIONS.iter().copied().chain([broken]).collect();
        assert!(
            pqauth_store_sql::migrate(&store, &list, now())
                .await
                .is_err()
        );
        assert_eq!(store.applied().await.unwrap().len(), MIGRATIONS.len());
        let schema = describe(&database.pool().await, "public").await;
        assert!(!schema.contains("pqauth_broken"));
        assert_eq!(store.check().await, Ok(()));
    });
}

#[test]
fn plt_3_sto_16_the_plan_on_a_plain_connection_puts_the_tables_into_the_schema_of_the_setting() {
    let database = TestDatabase::empty("plt_3_plan_schema");
    let reference = TestDatabase::empty("plt_3_plan_reference");
    run(async {
        // The operator sets the search path of the role of pqauth (STO-16).
        let store = PgStore::new(database.pool_with_search_path("auth").await)
            .schema("auth")
            .unwrap();
        let pending: Vec<&Migration> = MIGRATIONS.iter().collect();
        let script = store.plan_script(&pending, now());
        // The plan writes nothing. An external tool runs it on a plain connection,
        // with the default search path.
        let plain = database.pool().await;
        assert_eq!(describe(&plain, "auth").await, "");
        sqlx::raw_sql(sqlx::AssertSqlSafe(script))
            .execute(&plain)
            .await
            .unwrap();
        assert_eq!(store.check().await, Ok(()));
        assert_eq!(store.migrate(now()).await, Ok(0));
        PgStore::new(reference.pool().await)
            .migrate(now())
            .await
            .unwrap();
        assert_eq!(
            describe(&plain, "auth").await,
            describe(&reference.pool().await, "public").await
        );
        assert_eq!(describe(&plain, "public").await, "");
    });
}

#[test]
fn plt_3_sto_7_the_plan_on_a_plain_connection_gives_the_database_that_migrate_gives() {
    let database = TestDatabase::empty("plt_3_plan");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let pending: Vec<&Migration> = MIGRATIONS.iter().collect();
        sqlx::raw_sql(sqlx::AssertSqlSafe(store.plan_script(&pending, now())))
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(store.check().await, Ok(()));
        assert_eq!(store.migrate(now()).await, Ok(0));
    });
}

#[test]
fn sto_16_with_a_schema_setting_the_tables_go_into_the_schema() {
    let database = TestDatabase::empty("sto_16_schema");
    let reference = TestDatabase::empty("sto_16_reference");
    run(async {
        let pool = database.pool().await;
        pool.execute("CREATE SCHEMA auth").await.unwrap();
        let store = PgStore::new(pool.clone()).schema("auth").unwrap();
        assert_eq!(store.migrate(now()).await, Ok(MIGRATIONS.len()));
        PgStore::new(reference.pool().await)
            .migrate(now())
            .await
            .unwrap();
        // No file names a schema: the tables in auth are the tables of a usual database.
        assert_eq!(
            describe(&pool, "auth").await,
            describe(&reference.pool().await, "public").await
        );
        assert_eq!(describe(&pool, "public").await, "");
    });
}

#[test]
fn sto_16_migrate_creates_the_schema_of_the_setting_if_it_does_not_exist() {
    let database = TestDatabase::empty("sto_16_create");
    let reference = TestDatabase::empty("sto_16_create_reference");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone()).schema("auth_new").unwrap();
        assert_eq!(store.migrate(now()).await, Ok(MIGRATIONS.len()));
        PgStore::new(reference.pool().await)
            .migrate(now())
            .await
            .unwrap();
        assert_eq!(
            describe(&pool, "auth_new").await,
            describe(&reference.pool().await, "public").await
        );
        assert_eq!(describe(&pool, "public").await, "");
    });
}

#[test]
fn sto_16_migrate_succeeds_for_a_role_that_cannot_create_a_schema_when_the_schema_exists() {
    // The role drops after the database, because its tables are in the database.
    let role = TestRole::create("sto_16_role");
    let database = TestDatabase::empty("sto_16_role");
    run(async {
        let admin = database.pool().await;
        let grant = format!("CREATE SCHEMA auth AUTHORIZATION {}", role.name());
        admin.execute(sqlx::AssertSqlSafe(grant)).await.unwrap();
        let pool = database.pool_as(&role).await;
        // The role cannot create a schema in the database.
        assert!(pool.execute("CREATE SCHEMA other").await.is_err());
        let store = PgStore::new(pool).schema("auth").unwrap();
        assert_eq!(store.migrate(now()).await, Ok(MIGRATIONS.len()));
        assert_ne!(describe(&admin, "auth").await, "");
    });
}

#[test]
fn sto_16_the_check_at_startup_refuses_a_search_path_that_does_not_find_the_schema() {
    let database = TestDatabase::empty("sto_16_check");
    run(async {
        let pool = database.pool().await;
        pool.execute("CREATE SCHEMA auth").await.unwrap();
        pool.execute("CREATE SCHEMA other").await.unwrap();
        let store = PgStore::new(pool.clone()).schema("auth").unwrap();
        store.migrate(now()).await.unwrap();
        assert_eq!(
            store.check().await,
            Err(CheckError::Schema {
                expected: "auth".to_owned(),
                found: None
            })
        );
        PgStore::new(database.pool_with_search_path("other").await)
            .schema("other")
            .unwrap()
            .migrate(now())
            .await
            .unwrap();
        let wrong = PgStore::new(database.pool_with_search_path("other").await)
            .schema("auth")
            .unwrap();
        assert_eq!(
            wrong.check().await,
            Err(CheckError::Schema {
                expected: "auth".to_owned(),
                found: Some("other".to_owned())
            })
        );
        let right = PgStore::new(database.pool_with_search_path("auth").await)
            .schema("auth")
            .unwrap();
        assert_eq!(right.check().await, Ok(()));
    });
}

#[test]
fn sto_16_the_runner_leaves_no_search_path_on_the_connection() {
    let database = TestDatabase::empty("sto_16_set_local");
    run(async {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_with(database.options())
            .await
            .unwrap();
        pool.execute("CREATE SCHEMA auth").await.unwrap();
        let show = || async {
            sqlx::query(include_str!("../sql/search_path_show.sql"))
                .fetch_one(&pool)
                .await
                .unwrap()
                .get::<String, _>("search_path")
        };
        let before = show().await;
        let store = PgStore::new(pool.clone()).schema("auth").unwrap();
        store.migrate(now()).await.unwrap();
        assert_eq!(show().await, before);
    });
}

#[test]
fn sto_14_each_foreign_key_column_has_an_index() {
    let database = TestDatabase::migrated("sto_14_index");
    run(async {
        let pool = database.pool().await;
        let missing: Vec<String> =
            sqlx::query(include_str!("../sql/foreign_keys_without_index.sql"))
                .fetch_all(&pool)
                .await
                .unwrap()
                .iter()
                .map(|row| row.get("foreign_key"))
                .collect();
        assert_eq!(missing, Vec::<String>::new());
    });
}

#[test]
fn sto_4_no_column_has_a_json_type() {
    let database = TestDatabase::migrated("sto_4_json");
    run(async {
        let pool = database.pool().await;
        let rows = sqlx::query(include_str!("../sql/json_columns.sql"))
            .fetch_all(&pool)
            .await
            .unwrap();
        assert!(rows.is_empty());
    });
}

#[test]
fn sto_7_two_runs_at_the_same_time_on_one_new_database_apply_each_migration_one_time() {
    for _ in 0..5 {
        let database = TestDatabase::empty("sto_7_two_runs");
        run(async {
            let first = PgStore::new(database.pool().await);
            let second = PgStore::new(database.pool().await);
            let one = tokio::spawn(async move { first.migrate(now()).await });
            let two = tokio::spawn(async move { second.migrate(now()).await });
            let (one, two) = (one.await.unwrap(), two.await.unwrap());
            assert!(one.is_ok(), "{one:?}");
            assert!(two.is_ok(), "{two:?}");
            let first = PgStore::new(database.pool().await);
            let applied = first.applied().await.unwrap();
            assert_eq!(applied.len(), MIGRATIONS.len());
            assert_eq!(first.check().await, Ok(()));
        });
    }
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
    let database = TestDatabase::empty("sto_2_no_credentials");
    run(async {
        let store = PgStore::new(database.pool().await);
        store.migrate(now()).await.unwrap();
        let schema = describe(&database.pool().await, "public").await;
        assert!(schema.contains("column pqauth_users.id "));
        let tables = credentials_tables();
        assert!(tables.contains(&"pqauth_passwords".to_owned()));
        for table in tables {
            assert!(!schema.contains(&format!("{table}.")), "{table}");
        }
        assert!(MIGRATIONS.iter().all(|m| m.namespace != "credentials"));
    });
}

/// Records a migration of `namespace` in the database, and does not apply its file.
async fn record(pool: &PgPool, namespace: &str, checksum: &[u8]) {
    sqlx::query(include_str!("../sql/migration_insert.sql"))
        .bind(namespace)
        .bind(1_i32)
        .bind(checksum)
        .bind(time::OffsetDateTime::UNIX_EPOCH)
        .execute(pool)
        .await
        .unwrap();
}

#[cfg(not(feature = "credentials"))]
#[test]
fn sto_2_a_database_with_a_disabled_namespace_passes_the_migration_check() {
    let database = TestDatabase::empty("sto_2_disabled_namespace");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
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
    let database = TestDatabase::empty("sto_7_unknown_namespace");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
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
    let database = TestDatabase::empty("sto_2_no_two_factor");
    run(async {
        let store = PgStore::new(database.pool().await);
        store.migrate(now()).await.unwrap();
        let schema = describe(&database.pool().await, "public").await;
        assert!(schema.contains("column pqauth_users.id "));
        let tables = two_factor_tables();
        assert!(tables.contains(&"pqauth_totp".to_owned()));
        for table in tables {
            assert!(!schema.contains(&format!("{table}.")), "{table}");
        }
        assert!(MIGRATIONS.iter().all(|m| m.namespace != "two_factor"));
    });
}

#[cfg(not(feature = "two-factor"))]
#[test]
fn sto_2_a_database_with_the_disabled_two_factor_namespace_passes_the_migration_check() {
    let database = TestDatabase::empty("sto_2_disabled_two_factor");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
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
    let database = TestDatabase::empty("sto_2_no_oauth_client");
    run(async {
        let store = PgStore::new(database.pool().await);
        store.migrate(now()).await.unwrap();
        let schema = describe(&database.pool().await, "public").await;
        assert!(schema.contains("column pqauth_users.id "));
        let tables = tables_of("oauth_client");
        assert!(tables.contains(&"pqauth_identities".to_owned()));
        for table in tables {
            assert!(!schema.contains(&format!("{table}.")), "{table}");
        }
        assert!(MIGRATIONS.iter().all(|m| m.namespace != "oauth_client"));
    });
}

#[cfg(not(feature = "oauth-client"))]
#[test]
fn sto_2_a_database_with_the_disabled_oauth_client_namespace_passes_the_migration_check() {
    let database = TestDatabase::empty("sto_2_disabled_oauth_client");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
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
    let database = TestDatabase::empty("sto_2_no_tokens");
    run(async {
        let store = PgStore::new(database.pool().await);
        store.migrate(now()).await.unwrap();
        let schema = describe(&database.pool().await, "public").await;
        assert!(schema.contains("column pqauth_users.id "));
        let tables = tables_of("tokens");
        assert!(tables.contains(&"pqauth_signing_keys".to_owned()));
        for table in tables {
            assert!(!schema.contains(&format!("{table}.")), "{table}");
        }
        assert!(MIGRATIONS.iter().all(|m| m.namespace != "tokens"));
    });
}

#[cfg(not(feature = "tokens"))]
#[test]
fn sto_2_a_database_with_the_disabled_tokens_namespace_passes_the_migration_check() {
    let database = TestDatabase::empty("sto_2_disabled_tokens");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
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
    let database = TestDatabase::empty("sto_2_no_api_keys");
    run(async {
        let store = PgStore::new(database.pool().await);
        store.migrate(now()).await.unwrap();
        let schema = describe(&database.pool().await, "public").await;
        assert!(schema.contains("column pqauth_users.id "));
        let tables = tables_of("api_keys");
        assert!(tables.contains(&"pqauth_api_keys".to_owned()));
        for table in tables {
            assert!(!schema.contains(&format!("{table}.")), "{table}");
        }
        assert!(MIGRATIONS.iter().all(|m| m.namespace != "api_keys"));
    });
}

#[cfg(not(feature = "api-keys"))]
#[test]
fn sto_2_a_database_with_the_disabled_api_keys_namespace_passes_the_migration_check() {
    let database = TestDatabase::empty("sto_2_disabled_api_keys");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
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
    let database = TestDatabase::empty("sto_2_no_organizations");
    run(async {
        let store = PgStore::new(database.pool().await);
        store.migrate(now()).await.unwrap();
        let schema = describe(&database.pool().await, "public").await;
        assert!(schema.contains("column pqauth_users.id "));
        let tables = tables_of("organizations");
        assert!(tables.contains(&"pqauth_organizations".to_owned()));
        for table in tables {
            assert!(!schema.contains(&format!("{table}.")), "{table}");
        }
        assert!(MIGRATIONS.iter().all(|m| m.namespace != "organizations"));
    });
}

#[cfg(not(feature = "organizations"))]
#[test]
fn sto_2_a_database_with_the_disabled_organizations_namespace_passes_the_migration_check() {
    let database = TestDatabase::empty("sto_2_disabled_organizations");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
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
    let database = TestDatabase::empty("sto_2_no_admin");
    run(async {
        let store = PgStore::new(database.pool().await);
        store.migrate(now()).await.unwrap();
        let schema = describe(&database.pool().await, "public").await;
        assert!(schema.contains("column pqauth_users.id "));
        let tables = tables_of("admin");
        assert!(tables.contains(&"pqauth_bans".to_owned()));
        for table in tables {
            assert!(!schema.contains(&format!("{table}.")), "{table}");
        }
        assert!(MIGRATIONS.iter().all(|m| m.namespace != "admin"));
    });
}

#[cfg(not(feature = "admin"))]
#[test]
fn sto_2_a_database_with_the_disabled_admin_namespace_passes_the_migration_check() {
    let database = TestDatabase::empty("sto_2_disabled_admin");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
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
    let database = TestDatabase::empty("sto_2_no_oauth_provider");
    run(async {
        let store = PgStore::new(database.pool().await);
        store.migrate(now()).await.unwrap();
        let schema = describe(&database.pool().await, "public").await;
        assert!(schema.contains("column pqauth_users.id "));
        let tables = tables_of("oauth_provider");
        assert!(tables.contains(&"pqauth_oauth_clients".to_owned()));
        for table in tables {
            assert!(!schema.contains(&format!("{table}.")), "{table}");
        }
        assert!(MIGRATIONS.iter().all(|m| m.namespace != "oauth_provider"));
    });
}

#[cfg(not(feature = "oauth-provider"))]
#[test]
fn sto_2_a_database_with_the_disabled_oauth_provider_namespace_passes_the_migration_check() {
    let database = TestDatabase::empty("sto_2_disabled_oauth_provider");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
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
    let database = TestDatabase::empty("sto_2_no_passkeys");
    run(async {
        let store = PgStore::new(database.pool().await);
        store.migrate(now()).await.unwrap();
        let schema = describe(&database.pool().await, "public").await;
        assert!(schema.contains("column pqauth_users.id "));
        let tables = tables_of("passkeys");
        assert!(tables.contains(&"pqauth_passkeys".to_owned()));
        for table in tables {
            assert!(!schema.contains(&format!("{table}.")), "{table}");
        }
        assert!(MIGRATIONS.iter().all(|m| m.namespace != "passkeys"));
    });
}

#[cfg(not(feature = "passkeys"))]
#[test]
fn sto_2_a_database_with_the_disabled_passkeys_namespace_passes_the_migration_check() {
    let database = TestDatabase::empty("sto_2_disabled_passkeys");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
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

/// Removes from the schema text `schema` each line of a column, a constraint or an index
/// of one of the tables `tables`.
fn without_tables(schema: &str, tables: &[String]) -> String {
    let of_table = |line: &str| {
        tables.iter().any(|table| {
            line.starts_with(&format!("column {table}."))
                || line.starts_with(&format!("constraint {table}."))
                || line.contains(&format!(" ON {table} "))
        })
    };
    schema
        .lines()
        .filter(|line| !of_table(line))
        .fold(String::new(), |mut text, line| {
            text.push_str(line);
            text.push('\n');
            text
        })
}
