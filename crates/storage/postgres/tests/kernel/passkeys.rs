//! Calls of `PasskeyStore` at the same time on Postgres, and a passkey row that pqauth cannot
//! read (PKY-4, STO-3).

use std::collections::BTreeSet;

use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore as _};
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::{User, UserStore as _};
use pqauth_passkeys::store::{
    DEFAULT_MAX_PASSKEYS, PasskeyCreated, PasskeyStore as _, PasskeyUse, StoredPasskey,
};
use pqauth_store_postgres::PgStore;
use pqauth_types::{ChallengeId, PasskeyId, Timestamp, UserId};
use sqlx::types::Uuid;
use sqlx::types::time::OffsetDateTime;

use crate::support::{
    TestDatabase, commit_when_a_connection_waits, commit_when_connections_wait, run,
};

const CREATE_PASSKEY: &str = include_str!("../../sql/passkeys/passkey_create.sql");
const LOCK_USER: &str = include_str!("../../sql/passkeys/user_lock.sql");
const MARK_DELETED: &str = include_str!("../sql/user_mark_deleted.sql");
const LOCK_PASSKEY: &str = include_str!("../sql/passkey_row_lock.sql");
const LOCK_WAITS: &str = include_str!("../sql/lock_waits.sql");
const DENY_USER: &str = include_str!("../../sql/kernel/challenges_deny_user.sql");
const COUNT_PASSKEYS: &str = include_str!("../sql/passkeys_count.sql");
const INSERT_SESSION: &str = include_str!("../sql/session_insert.sql");
const LOCK_SESSION: &str = include_str!("../sql/session_row_lock.sql");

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

/// Waits until `count` connections wait for a lock, or until `task` ends. Gives `true` if the
/// task ended.
async fn wait_for_locks<T>(
    pool: &sqlx::PgPool,
    count: i64,
    task: &tokio::task::JoinHandle<T>,
) -> bool {
    loop {
        if task.is_finished() {
            return true;
        }
        let waits: i64 = sqlx::query_scalar(LOCK_WAITS)
            .fetch_one(pool)
            .await
            .unwrap();
        if waits >= count {
            return false;
        }
        tokio::task::yield_now().await;
    }
}

/// Gives the signature counter of `passkey` after a restore of its user.
async fn counter_after_restore(store: &PgStore, user: UserId, passkey: &StoredPasskey) -> u32 {
    assert_eq!(store.restore_user(user).await, Ok(true));
    let found = store.find_passkey(&passkey.credential_id).await.unwrap();
    found.unwrap().sign_count
}

/// A deletion that started before the batch of the use locks the principal. The batch waits for
/// the deletion, and the deleted user keeps an unchanged passkey (STO-19).
#[test]
fn sto_19_a_use_that_waits_for_the_deletion_of_the_user_changes_nothing() {
    let database = TestDatabase::migrated("sto_19_use_after_delete");
    run(async {
        let (store, pool, user) = given_store(&database).await;
        let written = passkey(1, user);
        let created = store.create_passkey(&written, DEFAULT_MAX_PASSKEYS).await;
        assert_eq!(created, Ok(PasskeyCreated::Created));
        // The deletion marked the principal, and it did not commit.
        let mut deletion = pool.begin().await.unwrap();
        let mark = sqlx::query(MARK_DELETED).bind(uuid(user)).bind(time(at(1)));
        mark.execute(&mut *deletion).await.unwrap();
        let other = store.clone();
        let id = written.id;
        let batch = tokio::spawn(async move { other.record_passkey_use(id, 8, true, at(2)).await });
        commit_when_a_connection_waits(&pool, deletion, &batch).await;
        assert_eq!(batch.await.unwrap(), Ok(PasskeyUse::NotFound));
        assert_eq!(counter_after_restore(&store, user, &written).await, 7);
    });
}

/// The batch of the use locks the principal, and then it waits for the passkey row. A deletion
/// that starts at this point waits for the batch. Thus the use comes before the deletion, and it
/// is correct to accept it (STO-19).
#[test]
fn sto_19_a_deletion_that_starts_during_a_use_waits_for_the_use() {
    let database = TestDatabase::migrated("sto_19_delete_during_use");
    run(async {
        let (store, pool, user) = given_store(&database).await;
        let written = passkey(1, user);
        let created = store.create_passkey(&written, DEFAULT_MAX_PASSKEYS).await;
        assert_eq!(created, Ok(PasskeyCreated::Created));
        let mut lock = pool.begin().await.unwrap();
        let row = sqlx::query(LOCK_PASSKEY).bind(uuid(written.id));
        row.execute(&mut *lock).await.unwrap();
        let other = store.clone();
        let id = written.id;
        let batch = tokio::spawn(async move { other.record_passkey_use(id, 8, true, at(2)).await });
        assert!(!wait_for_locks(&pool, 1, &batch).await);
        let other = store.clone();
        let deleted = tokio::spawn(async move { other.delete_user(user, at(1)).await });
        let deleted_first = wait_for_locks(&pool, 2, &deleted).await;
        lock.commit().await.unwrap();
        let result = batch.await.unwrap();
        assert_eq!(deleted.await.unwrap(), Ok(true));
        let counter = counter_after_restore(&store, user, &written).await;
        // A use after the deletion must change nothing.
        assert!(
            !deleted_first,
            "the deletion did not wait: {result:?}, counter {counter}"
        );
        assert_eq!(result, Ok(PasskeyUse::Accepted));
        assert_eq!(counter, 8);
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

/// Writes an open registration challenge of `user`, and gives its identifier (PKY-9).
async fn given_registration(store: &PgStore, user: UserId) -> ChallengeId {
    let challenge = Challenge {
        id: ChallengeId::new(at(0), [4; 10]).unwrap(),
        purpose: ChallengePurpose::PasskeyRegistration,
        user_id: Some(user),
        secret_digest: Some(TokenDigest::from_bytes([4; 32])),
        attempts: 0,
        max_attempts: 1,
        created_at: at(0),
        expires_at: at(600),
        consumed_at: None,
        denied_after_sign_in: None,
    };
    store.replace_challenge(&challenge).await.unwrap();
    challenge.id
}

/// Starts a transaction that wrote a passkey with the credential of [`passkey`], and did not
/// commit. A registration of this credential waits for it in the insert of the passkey, after
/// its claim.
async fn hold_the_credential(
    pool: &sqlx::PgPool,
    user: UserId,
) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut hold = pool.begin().await.unwrap();
    let written = sqlx::query(CREATE_PASSKEY)
        .bind(uuid(PasskeyId::new(at(0), [8; 10]).unwrap()))
        .bind(uuid(user))
        .bind(vec![1_u8; 32])
        .bind(vec![2_u8; 1952])
        .bind(-49_i16)
        .bind(0_i64)
        .bind(true)
        .bind(false)
        .bind(false)
        .bind(vec![3_u8; 16])
        .bind("Hold")
        .bind(time(at(0)))
        .bind(None::<OffsetDateTime>)
        .execute(&mut *hold)
        .await
        .unwrap();
    assert_eq!(written.rows_affected(), 1);
    hold
}

/// A deny that started before the registration holds the challenge row. The batch of the
/// registration waits for the deny, and then it does not claim the challenge. Thus it writes no
/// passkey (PKY-9, SES-11).
#[test]
fn pky_9_a_registration_that_waits_for_a_deny_writes_nothing() {
    let database = TestDatabase::migrated("pky_9_deny_first");
    run(async {
        let (store, pool, user) = given_store(&database).await;
        let challenge = given_registration(&store, user).await;
        // The deny marked the challenges of the user, and it did not commit.
        let mut deny = pool.begin().await.unwrap();
        let marked = sqlx::query(DENY_USER).bind(uuid(user)).bind(time(at(1)));
        assert_eq!(marked.execute(&mut *deny).await.unwrap().rows_affected(), 1);
        let other = store.clone();
        let batch = tokio::spawn(async move {
            let written = passkey(1, user);
            let created = other.register_passkey(&written, DEFAULT_MAX_PASSKEYS, challenge, at(2));
            created.await
        });
        commit_when_a_connection_waits(&pool, deny, &batch).await;
        assert_eq!(
            batch.await.unwrap(),
            Ok(PasskeyCreated::ChallengeNotClaimed)
        );
        assert_eq!(store.list_passkeys(user).await, Ok(Vec::new()));
    });
}

/// The batch of the registration claimed the challenge, and it waits before the commit. A deny
/// that starts at this point waits for the batch. Then a later statement of the deny sees the
/// new passkey (PKY-9, SES-11).
#[test]
fn pky_9_a_deny_that_waits_for_a_registration_sees_the_passkey() {
    let database = TestDatabase::migrated("pky_9_registration_first");
    run(async {
        let (store, pool, user) = given_store(&database).await;
        let challenge = given_registration(&store, user).await;
        let hold = hold_the_credential(&pool, user).await;
        let other = store.clone();
        let batch = tokio::spawn(async move {
            let written = passkey(1, user);
            let created = other.register_passkey(&written, DEFAULT_MAX_PASSKEYS, challenge, at(2));
            created.await
        });
        assert!(!wait_for_locks(&pool, 1, &batch).await);
        let deny_pool = pool.clone();
        let deny = tokio::spawn(async move {
            let mut deny = deny_pool.begin().await.unwrap();
            let marked = sqlx::query(DENY_USER).bind(uuid(user)).bind(time(at(3)));
            let marked = marked.execute(&mut *deny).await.unwrap().rows_affected();
            let count = sqlx::query_scalar::<_, i64>(COUNT_PASSKEYS).bind(uuid(user));
            let count = count.fetch_one(&mut *deny).await.unwrap();
            deny.commit().await.unwrap();
            (marked, count)
        });
        assert!(!wait_for_locks(&pool, 2, &deny).await);
        hold.rollback().await.unwrap();
        assert_eq!(batch.await.unwrap(), Ok(PasskeyCreated::Created));
        // The deny marks the claimed challenge, and it counts the new passkey.
        assert_eq!(deny.await.unwrap(), (1, 1));
        let secret = TokenDigest::from_bytes([4; 32]);
        let found = store.find_registration_challenge(&secret).await.unwrap();
        let found = found.unwrap();
        assert_eq!(found.consumed_at, Some(at(2)));
        assert_eq!(found.denied_after_sign_in, Some(true));
    });
}

/// The batch of the registration locks the principal, and it waits before the commit. A
/// deletion of the user that starts at this point waits for the batch, with no deadlock
/// (PKY-9, STO-19).
#[test]
fn sto_19_a_deletion_that_starts_during_a_registration_waits_for_it() {
    let database = TestDatabase::migrated("sto_19_delete_during_registration");
    run(async {
        let (store, pool, user) = given_store(&database).await;
        let challenge = given_registration(&store, user).await;
        let hold = hold_the_credential(&pool, user).await;
        let other = store.clone();
        let batch = tokio::spawn(async move {
            let written = passkey(1, user);
            let created = other.register_passkey(&written, DEFAULT_MAX_PASSKEYS, challenge, at(2));
            created.await
        });
        assert!(!wait_for_locks(&pool, 1, &batch).await);
        let other = store.clone();
        let deleted = tokio::spawn(async move { other.delete_user(user, at(3)).await });
        assert!(!wait_for_locks(&pool, 2, &deleted).await);
        hold.rollback().await.unwrap();
        assert_eq!(batch.await.unwrap(), Ok(PasskeyCreated::Created));
        assert_eq!(deleted.await.unwrap(), Ok(true));
        assert_eq!(store.restore_user(user).await, Ok(true));
        assert_eq!(store.list_passkeys(user).await.unwrap().len(), 1);
    });
}

/// Writes the session `id` of `user` with the token digest `n`.
async fn given_session(pool: &sqlx::PgPool, user: UserId, id: Uuid, n: u8) {
    let written = sqlx::query(INSERT_SESSION)
        .bind(id)
        .bind(uuid(user))
        .bind(vec![n; 32])
        .bind(time(at(0)))
        .bind(time(at(600)))
        .execute(pool)
        .await
        .unwrap();
    assert_eq!(written.rows_affected(), 1);
}

/// The batch of a deny locked the user row and deleted the new passkeys. It waits for a
/// session row before its commit. A registration that starts at this point waits for the batch.
/// Then it finds its challenge ended, and it writes nothing (PKY-11).
#[test]
fn pky_11_a_registration_that_waits_for_the_batch_of_a_deny_writes_nothing() {
    let database = TestDatabase::migrated("pky_11_deny_first");
    run(async {
        let (store, pool, user) = given_store(&database).await;
        let challenge = given_registration(&store, user).await;
        let session = uuid(pqauth_types::SessionId::new(at(0), [5; 10]).unwrap());
        given_session(&pool, user, session, 5).await;
        let mut hold = pool.begin().await.unwrap();
        let locked = sqlx::query(LOCK_SESSION).bind(session);
        assert_eq!(locked.execute(&mut *hold).await.unwrap().rows_affected(), 1);
        let other = store.clone();
        let deny = tokio::spawn(async move {
            let revoked = other.revoke_passkeys_added_since(user, at(0), at(1));
            revoked
                .await
                .map(pqauth_core::store::Committed::into_result)
        });
        assert!(!wait_for_locks(&pool, 1, &deny).await);
        let other = store.clone();
        let batch = tokio::spawn(async move {
            let written = passkey(1, user);
            let created = other.register_passkey(&written, DEFAULT_MAX_PASSKEYS, challenge, at(2));
            created.await
        });
        commit_when_connections_wait(&pool, hold, 2, core::slice::from_ref(&batch)).await;
        assert_eq!(
            batch.await.unwrap(),
            Ok(PasskeyCreated::ChallengeNotClaimed)
        );
        let revoked = deny.await.unwrap().unwrap().unwrap();
        assert_eq!(revoked.passkeys, []);
        assert_eq!(revoked.sessions.len(), 1);
        assert_eq!(store.list_passkeys(user).await, Ok(Vec::new()));
    });
}

/// The batch of the registration claimed the challenge, and it waits before the commit. The
/// batch of a deny that starts at this point waits for it. Then the deny deletes the new
/// passkey (PKY-11).
#[test]
fn pky_11_the_batch_of_a_deny_waits_for_a_registration_and_deletes_its_passkey() {
    let database = TestDatabase::migrated("pky_11_registration_first");
    run(async {
        let (store, pool, user) = given_store(&database).await;
        let challenge = given_registration(&store, user).await;
        let hold = hold_the_credential(&pool, user).await;
        let other = store.clone();
        let batch = tokio::spawn(async move {
            let written = passkey(1, user);
            let created = other.register_passkey(&written, DEFAULT_MAX_PASSKEYS, challenge, at(2));
            created.await
        });
        assert!(!wait_for_locks(&pool, 1, &batch).await);
        let other = store.clone();
        let deny = tokio::spawn(async move {
            let revoked = other.revoke_passkeys_added_since(user, at(0), at(3));
            revoked
                .await
                .map(pqauth_core::store::Committed::into_result)
        });
        assert!(!wait_for_locks(&pool, 2, &deny).await);
        hold.rollback().await.unwrap();
        assert_eq!(batch.await.unwrap(), Ok(PasskeyCreated::Created));
        let revoked = deny.await.unwrap().unwrap().unwrap();
        let ids: Vec<PasskeyId> = revoked.passkeys.iter().map(|p| p.id).collect();
        assert_eq!(ids, [passkey(1, user).id]);
        assert_eq!(store.list_passkeys(user).await, Ok(Vec::new()));
        // The deny also marks the claimed challenge (SES-11).
        let secret = TokenDigest::from_bytes([4; 32]);
        let found = store.find_registration_challenge(&secret).await.unwrap();
        assert_eq!(found.unwrap().denied_after_sign_in, Some(true));
    });
}

/// STO-3: Postgres reads the rows before its commit. Thus a corrupt session row drops the
/// transaction of the deny, and the new passkey stays.
#[test]
fn sto_3_a_corrupt_session_row_drops_the_batch_of_a_deny() {
    let database = TestDatabase::migrated("sto_3_deny_corrupt");
    run(async {
        let (store, pool, user) = given_store(&database).await;
        let written = passkey(1, user);
        let created = store.create_passkey(&written, DEFAULT_MAX_PASSKEYS).await;
        assert_eq!(created, Ok(PasskeyCreated::Created));
        // A UUID of the version 4. pqauth writes only the version 7.
        let corrupt: Uuid = "0193a5e2-7c3b-4d4e-8f1a-2b3c4d5e6f70".parse().unwrap();
        given_session(&pool, user, corrupt, 6).await;
        let revoked = store.revoke_passkeys_added_since(user, at(0), at(1)).await;
        assert_eq!(revoked.err(), Some(StoreError::InvalidRow));
        assert_eq!(store.list_passkeys(user).await.unwrap().len(), 1);
    });
}

/// The deletions of the two ML-DSA passkeys of a user start at the same time, and each one waits
/// for the lock of the user. Each statement examines the other passkey after the lock. Thus one
/// passkey stays (PKY-10, PKY-12).
#[test]
fn pky_12_two_deletions_of_the_last_two_passkeys_at_the_same_time_leave_one() {
    let database = TestDatabase::migrated("pky_12_delete_race");
    run(async {
        let (store, pool, user) = given_store(&database).await;
        let rows = [1, 2].map(|n| StoredPasskey {
            credential_id: vec![n; 32],
            ..passkey(n, user)
        });
        for row in &rows {
            let created = store.create_passkey(row, DEFAULT_MAX_PASSKEYS).await;
            assert_eq!(created, Ok(PasskeyCreated::Created));
        }
        let mut lock = pool.begin().await.unwrap();
        sqlx::query(include_str!("../sql/principal_update_lock.sql"))
            .bind(uuid(user))
            .execute(&mut *lock)
            .await
            .unwrap();
        let tasks = rows.map(|row| {
            let store = store.clone();
            tokio::spawn(async move { store.delete_passkey_if_other(user, row.id).await })
        });
        commit_when_connections_wait(&pool, lock, 2, &tasks).await;
        let mut found = Vec::new();
        for task in tasks {
            found.push(task.await.unwrap());
        }
        let deleted = found.iter().filter(|r| **r == Ok(true));
        assert_eq!(deleted.count(), 1, "{found:?}");
        assert!(found.contains(&Ok(false)), "{found:?}");
        assert_eq!(store.list_passkeys(user).await.unwrap().len(), 1);
    });
}
