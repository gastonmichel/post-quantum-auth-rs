//! The races of the API keys on Postgres (AKY-1, STO-3, STO-19).
//!
//! Each call uses a different connection. A test holds the lock of a row, and thus it selects
//! the point at which a batch stops.

use pqauth_api_keys::store::{ApiKeyStore as _, KeyChanges, StoredApiKey};
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::{User, UserStore as _};
use pqauth_store_postgres::PgStore;
use pqauth_types::{ApiKeyId, Timestamp, UserId};
use sqlx::types::Uuid;
use sqlx::types::time::OffsetDateTime;

use crate::support::{TestDatabase, commit_when_a_connection_waits, run};

const LOCK_OWNER: &str = include_str!("../../sql/api_keys/owner_lock.sql");
const CREATE: &str = include_str!("../../sql/api_keys/key_create.sql");
const DELETE_SCOPES: &str = include_str!("../../sql/api_keys/scopes_delete.sql");
const CREATE_SCOPES: &str = include_str!("../../sql/api_keys/scopes_create.sql");
const DELETE_USER: &str = include_str!("../sql/user_mark_deleted.sql");
const LOCK_KEY: &str = include_str!("../sql/api_key_row_lock.sql");

fn at(seconds: i64) -> Timestamp {
    Timestamp::from_unix_micros(1_796_460_191_000_000 + seconds * 1_000_000).unwrap()
}

fn uuid(id: impl core::fmt::Display) -> Uuid {
    id.to_string().parse().unwrap()
}

fn digest(n: u8) -> TokenDigest {
    TokenDigest::from_bytes([n; 32])
}

async fn given_user(store: &PgStore) -> UserId {
    let user = User {
        id: UserId::new(at(0), [1; 10]).unwrap(),
        email: None,
        email_verified_at: None,
        name: None,
    };
    store.create_user(&user, at(0)).await.unwrap();
    user.id
}

fn key(n: u8, user: UserId) -> StoredApiKey {
    StoredApiKey {
        id: ApiKeyId::new(at(0), [n; 10]).unwrap(),
        owner_id: user.into(),
        created_by: None,
        name: String::from("ci"),
        display_prefix: String::from("AAAAAAAA"),
        scopes: vec![String::from("project:read")],
        rate_limit: None,
        expires_at: Some(at(1_000_000)),
        last_used_at: None,
        created_at: at(0),
    }
}

#[test]
fn aky_1_a_creation_that_waits_for_a_creation_counts_its_key() {
    let database = TestDatabase::migrated("aky_1_count");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let user = given_user(&store).await;
        // The first batch wrote its key, and it did not commit.
        let mut first = pool.begin().await.unwrap();
        let lock = sqlx::query(LOCK_OWNER).bind(uuid(user));
        lock.execute(&mut *first).await.unwrap();
        let written = sqlx::query(CREATE)
            .bind(uuid(key(1, user).id))
            .bind(uuid(user))
            .bind(None::<Uuid>)
            .bind("ci")
            .bind("AAAAAAAA")
            .bind([1_u8; 32].as_slice())
            .bind(None::<i64>)
            .bind(None::<OffsetDateTime>)
            .bind(OffsetDateTime::UNIX_EPOCH)
            .bind(1_i64)
            .execute(&mut *first)
            .await
            .unwrap();
        assert_eq!(written.rows_affected(), 1);
        let other = store.clone();
        let batch = tokio::task::spawn(async move {
            let key = key(2, user);
            other.create_api_key(&key, &digest(2), 1).await
        });
        commit_when_a_connection_waits(&pool, first, &batch).await;
        assert_eq!(batch.await.unwrap(), Ok(false));
        let keys = store.list_api_keys(user.into()).await.unwrap();
        assert_eq!(keys.len(), 1);
    });
}

#[test]
fn sto_19_a_creation_that_waits_for_the_delete_of_the_owner_writes_no_key() {
    let database = TestDatabase::migrated("aky_1_delete");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let user = given_user(&store).await;
        let mut delete = pool.begin().await.unwrap();
        let mark = sqlx::query(DELETE_USER);
        let mark = mark.bind(uuid(user)).bind(OffsetDateTime::UNIX_EPOCH);
        mark.execute(&mut *delete).await.unwrap();
        let other = store.clone();
        let batch = tokio::task::spawn(async move {
            let key = key(1, user);
            other.create_api_key(&key, &digest(1), 50).await
        });
        commit_when_a_connection_waits(&pool, delete, &batch).await;
        assert_eq!(batch.await.unwrap(), Err(StoreError::Deleted));
    });
}

#[test]
fn aky_1_two_changes_of_the_scopes_at_the_same_time_do_not_mix() {
    let database = TestDatabase::migrated("aky_1_scopes");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let user = given_user(&store).await;
        let written = key(1, user);
        let created = store.create_api_key(&written, &digest(1), 50).await;
        assert_eq!(created, Ok(true));
        // The first change replaced the scopes, and it did not commit.
        let mut first = pool.begin().await.unwrap();
        let id = uuid(written.id);
        let lock = sqlx::query(LOCK_KEY).bind(id);
        lock.execute(&mut *first).await.unwrap();
        let delete = sqlx::query(DELETE_SCOPES).bind(id);
        delete.execute(&mut *first).await.unwrap();
        let scopes = vec![String::from("project:delete")];
        let create = sqlx::query(CREATE_SCOPES).bind(id).bind(scopes);
        create.execute(&mut *first).await.unwrap();
        let other = store.clone();
        let batch = tokio::task::spawn(async move {
            let changes = KeyChanges {
                scopes: Some(vec![String::from("project:update")]),
                ..KeyChanges::default()
            };
            let owner = user.into();
            other
                .update_api_key(owner, written.id, &changes, at(1))
                .await
        });
        commit_when_a_connection_waits(&pool, first, &batch).await;
        assert_eq!(batch.await.unwrap(), Ok(true));
        let key = store.find_api_key(user.into(), written.id).await;
        assert_eq!(key.unwrap().unwrap().scopes, ["project:update"]);
    });
}
