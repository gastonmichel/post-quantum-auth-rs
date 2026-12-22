//! Calls of `PasskeyStore` at the same time on Postgres, and a passkey row that pqauth cannot
//! read (PKY-4, STO-3).

use std::collections::BTreeSet;

use pqauth_core::store::StoreError;
use pqauth_core::user::{User, UserStore as _};
use pqauth_passkeys::store::{
    DEFAULT_MAX_PASSKEYS, PasskeyCreated, PasskeyStore as _, PasskeyUse, StoredPasskey,
};
use pqauth_store_postgres::PgStore;
use pqauth_types::{PasskeyId, Timestamp, UserId};
use sqlx::types::Uuid;
use sqlx::types::time::OffsetDateTime;

use crate::support::{
    TestDatabase, commit_when_a_connection_waits, commit_when_connections_wait, run,
};

const CREATE_PASSKEY: &str = include_str!("../../sql/passkeys/passkey_create.sql");
const LOCK_USER: &str = include_str!("../../sql/passkeys/user_lock.sql");

fn at(seconds: i64) -> Timestamp {
    Timestamp::from_unix_micros(1_796_460_191_000_000 + seconds * 1_000_000).unwrap()
}

fn time(at: Timestamp) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(at.unix_micros()) * 1_000).unwrap()
}

fn uuid(id: impl core::fmt::Display) -> Uuid {
    id.to_string().parse().unwrap()
}

fn passkey(n: u8, user: UserId) -> StoredPasskey {
    StoredPasskey {
        id: PasskeyId::new(at(0), [n; 10]).unwrap(),
        user_id: user,
        credential_id: vec![1; 32],
        public_key: vec![2; 1952],
        algorithm: -49,
        sign_count: 7,
        user_verified_at_registration: true,
        backup_eligible: true,
        backed_up: false,
        aaguid: [3; 16],
        name: format!("Passkey {n}"),
        transports: BTreeSet::from(["internal".to_owned()]),
        created_at: at(0),
        last_used_at: None,
    }
}

/// Gives a store on a migrated database, with one user.
async fn given_store(database: &TestDatabase) -> (PgStore, sqlx::PgPool, UserId) {
    let pool = database.pool().await;
    let store = PgStore::new(pool.clone());
    let user = UserId::new(at(0), [9; 10]).unwrap();
    let row = User {
        id: user,
        email: None,
        email_verified_at: None,
        name: None,
    };
    store.create_user(&row, at(0)).await.unwrap();
    (store, pool, user)
}

#[test]
fn pky_4_one_of_two_creations_of_one_credential_at_the_same_time_writes_it() {
    let database = TestDatabase::migrated("pky_4_create");
    run(async {
        let (store, pool, user) = given_store(&database).await;
        // The lock of the principal holds the two batches at their start.
        let mut lock = pool.begin().await.unwrap();
        sqlx::query(include_str!("../sql/principal_update_lock.sql"))
            .bind(uuid(user))
            .execute(&mut *lock)
            .await
            .unwrap();
        let tasks = [1, 2].map(|n| {
            let store = store.clone();
            tokio::spawn(async move {
                store
                    .create_passkey(&passkey(n, user), DEFAULT_MAX_PASSKEYS)
                    .await
            })
        });
        commit_when_connections_wait(&pool, lock, 2, &tasks).await;
        let mut found = Vec::new();
        for task in tasks {
            found.push(task.await.unwrap());
        }
        let created = found.iter().filter(|r| **r == Ok(PasskeyCreated::Created));
        assert_eq!(created.count(), 1, "{found:?}");
        let taken = found
            .iter()
            .filter(|r| **r == Ok(PasskeyCreated::CredentialTaken));
        assert_eq!(taken.count(), 1, "{found:?}");
        assert_eq!(store.list_passkeys(user).await.unwrap().len(), 1);
    });
}

#[test]
fn pky_4_a_creation_that_waits_for_a_creation_counts_its_passkey() {
    let database = TestDatabase::migrated("pky_4_count");
    run(async {
        let (store, pool, user) = given_store(&database).await;
        // The first batch wrote its passkey, and it did not commit.
        let mut first = pool.begin().await.unwrap();
        let lock = sqlx::query(LOCK_USER).bind(uuid(user));
        lock.execute(&mut *first).await.unwrap();
        let written = sqlx::query(CREATE_PASSKEY)
            .bind(uuid(passkey(1, user).id))
            .bind(uuid(user))
            .bind(vec![5_u8; 32])
            .bind(vec![2_u8; 1952])
            .bind(-49_i16)
            .bind(0_i64)
            .bind(true)
            .bind(false)
            .bind(false)
            .bind(vec![3_u8; 16])
            .bind("First")
            .bind(time(at(0)))
            .bind(None::<OffsetDateTime>)
            .execute(&mut *first)
            .await
            .unwrap();
        assert_eq!(written.rows_affected(), 1);
        let other = store.clone();
        let batch = tokio::spawn(async move { other.create_passkey(&passkey(2, user), 1).await });
        commit_when_a_connection_waits(&pool, first, &batch).await;
        assert_eq!(batch.await.unwrap(), Ok(PasskeyCreated::LimitReached));
        assert_eq!(store.list_passkeys(user).await.unwrap().len(), 1);
    });
}

#[test]
fn pky_4_one_of_two_uses_with_one_counter_at_the_same_time_is_accepted() {
    let database = TestDatabase::migrated("pky_4_use");
    run(async {
        let (store, pool, user) = given_store(&database).await;
        let written = passkey(1, user);
        let created = store.create_passkey(&written, DEFAULT_MAX_PASSKEYS).await;
        assert_eq!(created, Ok(PasskeyCreated::Created));
        let mut lock = pool.begin().await.unwrap();
        sqlx::query(include_str!("../sql/passkey_row_lock.sql"))
            .bind(uuid(written.id))
            .execute(&mut *lock)
            .await
            .unwrap();
        let tasks = [1, 2].map(|n| {
            let store = store.clone();
            let id = written.id;
            tokio::spawn(async move { store.record_passkey_use(id, 8, true, at(n)).await })
        });
        commit_when_connections_wait(&pool, lock, 2, &tasks).await;
        let mut found = Vec::new();
        for task in tasks {
            found.push(task.await.unwrap());
        }
        found.sort_by_key(|result| format!("{result:?}"));
        let expected = [Ok(PasskeyUse::Accepted), Ok(PasskeyUse::PossibleClone)];
        assert_eq!(found, expected);
        let found = store.find_passkey(&written.credential_id).await.unwrap();
        assert_eq!(found.map(|found| found.sign_count), Some(8));
    });
}

/// Only a different program can write such a row (STO-3). The read gives the error of the row.
#[test]
fn sto_3_a_passkey_row_that_pqauth_cannot_read_gives_an_invalid_row() {
    let database = TestDatabase::migrated("sto_3_passkey");
    run(async {
        let (store, pool, user) = given_store(&database).await;
        // A UUID of the version 4. pqauth writes only the version 7.
        let corrupt: Uuid = "0193a5e2-7c3b-4d4e-8f1a-2b3c4d5e6f70".parse().unwrap();
        let row = sqlx::query(CREATE_PASSKEY)
            .bind(corrupt)
            .bind(uuid(user))
            .bind(vec![1_u8; 32])
            .bind(vec![2_u8; 1952])
            .bind(-49_i16)
            .bind(0_i64)
            .bind(true)
            .bind(false)
            .bind(false)
            .bind(vec![3_u8; 16])
            .bind("Corrupt")
            .bind(time(at(0)))
            .bind(None::<OffsetDateTime>);
        row.execute(&pool).await.unwrap();
        let found = store.find_passkey(&[1; 32]).await;
        assert_eq!(found, Err(StoreError::InvalidRow));
        assert_eq!(store.list_passkeys(user).await, Err(StoreError::InvalidRow));
    });
}
