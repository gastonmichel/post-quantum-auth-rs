//! The purge with the tables of an application on Postgres (STO-14, STO-19, STO-20).

use pqauth_core::maintenance::MaintenanceStore as _;
use pqauth_core::store::StoreError;
use pqauth_core::user::{User, UserStore as _};
use pqauth_store_postgres::PgStore;
use pqauth_types::{Email, Timestamp, UserId};
use sqlx::PgPool;
use sqlx::types::Uuid;

use crate::support::{TestDatabase, run};

fn at(seconds: i64) -> Timestamp {
    Timestamp::from_unix_micros(1_796_460_191_000_000 + seconds * 1_000_000).unwrap()
}

fn user(n: u8) -> User {
    User {
        id: UserId::new(at(0), [n; 10]).unwrap(),
        email: Some(Email::new(format!("user{n}@example.com"))),
        email_verified_at: None,
        name: None,
    }
}

fn uuid(id: UserId) -> Uuid {
    Uuid::parse_str(&id.to_string()).unwrap()
}

async fn execute(pool: &PgPool, sql: &'static str) {
    sqlx::query(sql).execute(pool).await.unwrap();
}

#[test]
fn sto_19_a_purge_sets_each_actor_column_to_null_and_removes_the_owned_rows() {
    let database = TestDatabase::migrated("sto_19");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let (ada, bob) = (user(1), user(2));
        store.create_user(&ada, at(0)).await.unwrap();
        store.create_user(&bob, at(0)).await.unwrap();
        execute(&pool, include_str!("../sql/application_notes_create.sql")).await;
        for (row, owner) in [(1, ada.id), (2, bob.id)] {
            sqlx::query(include_str!("../sql/application_note_insert.sql"))
                .bind(row)
                .bind(uuid(owner))
                .bind(uuid(ada.id))
                .execute(&pool)
                .await
                .unwrap();
        }
        store.delete_user(ada.id, at(1)).await.unwrap();

        assert_eq!(store.purge_user(ada.id).await, Ok(true));

        let created_by = |row: i32| {
            sqlx::query_scalar::<_, Option<Uuid>>(include_str!(
                "../sql/application_note_created_by.sql"
            ))
            .bind(row)
            .fetch_optional(&pool)
        };
        // The row that the user owned is gone. The row of a different owner stays, with no actor.
        assert_eq!(created_by(1).await.unwrap(), None);
        assert_eq!(created_by(2).await.unwrap(), Some(None));
    });
}

#[test]
fn sto_19_an_application_row_with_restrict_stops_the_purge_with_no_change() {
    let database = TestDatabase::migrated("sto_19");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let ada = user(1);
        store.create_user(&ada, at(0)).await.unwrap();
        execute(
            &pool,
            include_str!("../sql/application_projects_create.sql"),
        )
        .await;
        sqlx::query(include_str!("../sql/application_project_insert.sql"))
            .bind(1)
            .bind(uuid(ada.id))
            .execute(&pool)
            .await
            .unwrap();
        store.delete_user(ada.id, at(1)).await.unwrap();

        assert_eq!(store.purge_user(ada.id).await, Err(StoreError::Constraint));
        assert!(store.count_purge(ada.id).await.unwrap().is_some());

        execute(
            &pool,
            include_str!("../sql/application_projects_delete.sql"),
        )
        .await;
        assert_eq!(store.purge_user(ada.id).await, Ok(true));
    });
}

#[test]
fn sto_9_an_application_row_with_restrict_stops_the_purge_of_maintenance_with_no_change() {
    let database = TestDatabase::migrated("sto_9");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let ada = user(1);
        store.create_user(&ada, at(0)).await.unwrap();
        execute(
            &pool,
            include_str!("../sql/application_projects_create.sql"),
        )
        .await;
        sqlx::query(include_str!("../sql/application_project_insert.sql"))
            .bind(1)
            .bind(uuid(ada.id))
            .execute(&pool)
            .await
            .unwrap();
        store.delete_user(ada.id, at(1)).await.unwrap();

        assert_eq!(
            store.purge_deleted_user(ada.id, at(2)).await,
            Err(StoreError::Constraint)
        );
        assert!(store.count_purge(ada.id).await.unwrap().is_some());

        execute(
            &pool,
            include_str!("../sql/application_projects_delete.sql"),
        )
        .await;
        assert_eq!(store.purge_deleted_user(ada.id, at(2)).await, Ok(true));
    });
}

#[test]
fn sto_19_count_purge_counts_only_the_tables_of_the_enabled_features() {
    // The template of `cargo xtask test` has the tables of each feature. Thus this
    // database gets only the migrations of this build (STO-2).
    let database = TestDatabase::empty("sto_19_count_purge");
    run(async {
        let store = PgStore::new(database.pool().await);
        store.migrate(at(0)).await.unwrap();
        let ada = user(1);
        store.create_user(&ada, at(0)).await.unwrap();
        store.delete_user(ada.id, at(1)).await.unwrap();

        let plan = store.count_purge(ada.id).await.unwrap().unwrap();
        let tables: Vec<&str> = plan.iter().map(|rows| rows.table).collect();
        assert!(tables.contains(&"pqauth_users"));
        assert_eq!(
            tables.contains(&"pqauth_passwords"),
            cfg!(feature = "credentials")
        );
    });
}

#[test]
fn sto_19_count_purge_counts_the_two_factor_tables_only_with_the_feature() {
    // The template of `cargo xtask test` has the tables of each feature. Thus this
    // database gets only the migrations of this build (STO-2).
    let database = TestDatabase::empty("sto_19_count_purge_two_factor");
    run(async {
        let store = PgStore::new(database.pool().await);
        store.migrate(at(0)).await.unwrap();
        let ada = user(1);
        store.create_user(&ada, at(0)).await.unwrap();
        store.delete_user(ada.id, at(1)).await.unwrap();

        let plan = store.count_purge(ada.id).await.unwrap().unwrap();
        let tables: Vec<&str> = plan.iter().map(|rows| rows.table).collect();
        for table in ["pqauth_totp", "pqauth_recovery_codes"] {
            assert_eq!(
                tables.contains(&table),
                cfg!(feature = "two-factor"),
                "{table}"
            );
        }
    });
}

#[test]
fn sto_19_count_purge_counts_the_oauth_client_tables_only_with_the_feature() {
    // The template of `cargo xtask test` has the tables of each feature. Thus this
    // database gets only the migrations of this build (STO-2).
    let database = TestDatabase::empty("sto_19_count_purge_oauth_client");
    run(async {
        let store = PgStore::new(database.pool().await);
        store.migrate(at(0)).await.unwrap();
        let ada = user(1);
        store.create_user(&ada, at(0)).await.unwrap();
        store.delete_user(ada.id, at(1)).await.unwrap();

        let plan = store.count_purge(ada.id).await.unwrap().unwrap();
        let tables: Vec<&str> = plan.iter().map(|rows| rows.table).collect();
        for table in [
            "pqauth_identities",
            "pqauth_identity_scopes",
            "pqauth_oauth_states",
            "pqauth_oauth_state_scopes",
        ] {
            assert_eq!(
                tables.contains(&table),
                cfg!(feature = "oauth-client"),
                "{table}"
            );
        }
    });
}
