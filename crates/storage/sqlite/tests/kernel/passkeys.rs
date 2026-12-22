//! Calls of `PasskeyStore` at the same time on a database file with more than one connection, and
//! a passkey row that pqauth cannot read (PKY-4, STO-3).

use std::collections::BTreeSet;

use pqauth_core::store::StoreError;
use pqauth_core::user::{User, UserStore as _};
use pqauth_passkeys::store::{
    DEFAULT_MAX_PASSKEYS, PasskeyCreated, PasskeyStore as _, PasskeyUse, StoredPasskey,
};
use pqauth_store_sqlite::SqliteStore;
use pqauth_types::{PasskeyId, Timestamp, UserId};

use crate::races::{CALLS, given, race, user_id};
use crate::support::{TestFile, run};

const CREATE_PASSKEY: &str = include_str!("../../sql/passkeys/passkey_create.sql");

fn at(seconds: i64) -> Timestamp {
    Timestamp::from_unix_micros(1_796_460_191_000_000 + seconds * 1_000_000).unwrap()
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

/// Gives a migrated store on a database file, with one user.
async fn given_store(file: &TestFile) -> (SqliteStore, sqlx::SqlitePool, UserId) {
    let pool = file.pool().await;
    let store = SqliteStore::new(pool.clone());
    store.migrate(at(0)).await.unwrap();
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
    let file = TestFile::new("pky_4_create");
    run(async {
        let (store, pool, user) = given_store(&file).await;
        // The write lock of the database holds the two batches at their start.
        let lock = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        let tasks = [1, 2].map(|n| {
            let store = store.clone();
            tokio::task::spawn(async move {
                store
                    .create_passkey(&passkey(n, user), DEFAULT_MAX_PASSKEYS)
                    .await
            })
        });
        tokio::task::yield_now().await;
        lock.commit().await.unwrap();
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
        pool.close().await;
    });
}

#[test]
fn pky_4_creations_at_the_same_time_stop_at_the_maximum_count() {
    given("pky_4_maximum", |store| async move {
        let mut found = race(&store, |store, n| async move {
            let passkey = StoredPasskey {
                credential_id: vec![n; 32],
                ..passkey(n, user_id(1))
            };
            store.create_passkey(&passkey, 3).await
        })
        .await;
        found.sort_by_key(|result| format!("{result:?}"));
        let (created, full) = (
            Ok(PasskeyCreated::Created),
            Ok(PasskeyCreated::LimitReached),
        );
        let mut expected = vec![full; usize::from(CALLS) - 3];
        expected.extend([created; 3]);
        expected.sort_by_key(|result| format!("{result:?}"));
        assert_eq!(found, expected);
        assert_eq!(store.list_passkeys(user_id(1)).await.unwrap().len(), 3);
    });
}

#[test]
fn pky_4_one_of_two_uses_with_one_counter_at_the_same_time_is_accepted() {
    let file = TestFile::new("pky_4_use");
    run(async {
        let (store, pool, user) = given_store(&file).await;
        let written = passkey(1, user);
        let created = store.create_passkey(&written, DEFAULT_MAX_PASSKEYS).await;
        assert_eq!(created, Ok(PasskeyCreated::Created));
        let lock = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        let tasks = [1, 2].map(|n| {
            let store = store.clone();
            let id = written.id;
            tokio::task::spawn(async move { store.record_passkey_use(id, 8, true, at(n)).await })
        });
        tokio::task::yield_now().await;
        lock.commit().await.unwrap();
        let mut found = Vec::new();
        for task in tasks {
            found.push(task.await.unwrap());
        }
        found.sort_by_key(|result| format!("{result:?}"));
        let expected = [Ok(PasskeyUse::Accepted), Ok(PasskeyUse::PossibleClone)];
        assert_eq!(found, expected);
        let found = store.find_passkey(&written.credential_id).await.unwrap();
        assert_eq!(found.map(|found| found.sign_count), Some(8));
        pool.close().await;
    });
}

/// Only a different program can write such a row (STO-3). The read gives the error of the row.
#[test]
fn sto_3_a_passkey_row_that_pqauth_cannot_read_gives_an_invalid_row() {
    let file = TestFile::new("sto_3_passkey");
    run(async {
        let (store, pool, user) = given_store(&file).await;
        // A UUID of the version 4. pqauth writes only the version 7.
        let corrupt = "0193a5e2-7c3b-4d4e-8f1a-2b3c4d5e6f70";
        let row = sqlx::query(CREATE_PASSKEY)
            .bind(corrupt)
            .bind(user.to_string())
            .bind(vec![1_u8; 32])
            .bind(vec![2_u8; 1952])
            .bind(-49_i64)
            .bind(0_i64)
            .bind(1_i64)
            .bind(0_i64)
            .bind(0_i64)
            .bind(vec![3_u8; 16])
            .bind("Corrupt")
            .bind(at(0).unix_micros())
            .bind(None::<i64>);
        row.execute(&pool).await.unwrap();
        let found = store.find_passkey(&[1; 32]).await;
        assert_eq!(found, Err(StoreError::InvalidRow));
        assert_eq!(store.list_passkeys(user).await, Err(StoreError::InvalidRow));
        pool.close().await;
    });
}

/// STO-3: SQLite reads the rows after its commit. Thus a corrupt session row does not stop the
/// list of a deny. The new passkey and the sessions are gone, and the result keeps the error of
/// the row with the readable rows.
#[test]
fn sto_3_pky_11_a_corrupt_session_row_does_not_stop_the_list_of_a_deny() {
    let file = TestFile::new("sto_3_deny_corrupt");
    run(async {
        let (store, pool, user) = given_store(&file).await;
        let written = passkey(1, user);
        let created = store.create_passkey(&written, DEFAULT_MAX_PASSKEYS).await;
        assert_eq!(created, Ok(PasskeyCreated::Created));
        sqlx::query(include_str!("../sql/session_insert_bytes.sql"))
            .bind(vec![0xFF_u8; 36])
            .bind(user.to_string())
            .bind(vec![200_u8; 32])
            .execute(&pool)
            .await
            .unwrap();
        let revoked = store.revoke_passkeys_added_since(user, at(0), at(1)).await;
        let (revoked, rows) = revoked.unwrap().into_parts();
        assert_eq!(rows, Err(StoreError::InvalidRow));
        let ids: Vec<PasskeyId> = revoked.passkeys.iter().map(|p| p.id).collect();
        assert_eq!(ids, [written.id]);
        assert!(revoked.sessions.is_empty());
        assert_eq!(store.list_passkeys(user).await, Ok(Vec::new()));
        let left: i64 = sqlx::query_scalar(include_str!("../sql/sessions_count.sql"))
            .bind(user.to_string())
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(left, 0);
    });
}
