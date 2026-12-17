//! The races of the batches of the credentials feature on Postgres (CRD-5, CRD-6, STO-3).
//!
//! The test holds the lock of the user row. Each batch then waits when it writes a
//! challenge of the user, after the batch ended or deleted the earlier rows. Then the
//! test commits, and the two batches continue at the same time.

use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore as _};
use pqauth_core::store::TokenDigest;
use pqauth_core::user::{User, UserStore as _};
use pqauth_credentials::store::{CredentialStore as _, PendingEmailChange, PendingSignUp};
use pqauth_store_postgres::PgStore;
use pqauth_types::{ChallengeId, Email, Timestamp, UserId};
use sqlx::types::Uuid;

use crate::support::{TestDatabase, commit_when_connections_wait, run};

fn at(seconds: i64) -> Timestamp {
    Timestamp::from_unix_micros(1_796_460_191_000_000 + seconds * 1_000_000).unwrap()
}

fn user() -> User {
    User {
        id: UserId::new(at(0), [1; 10]).unwrap(),
        email: Some(Email::new(String::from("user1@example.com"))),
        email_verified_at: Some(at(0)),
        name: None,
    }
}

fn link(n: u8, user: UserId, purpose: ChallengePurpose) -> Challenge {
    Challenge {
        id: ChallengeId::new(at(1), [n; 10]).unwrap(),
        purpose,
        user_id: Some(user),
        secret_digest: Some(TokenDigest::from_bytes([n; 32])),
        attempts: 0,
        max_attempts: 5,
        created_at: at(1),
        expires_at: at(600),
        consumed_at: None,
        denied_after_sign_in: None,
    }
}

/// Starts a transaction that holds the lock of the user row of `user`.
async fn lock_user_row(
    pool: &sqlx::PgPool,
    user: UserId,
) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut transaction = pool.begin().await.unwrap();
    sqlx::query(include_str!("../sql/user_row_lock.sql"))
        .bind(Uuid::parse_str(&user.to_string()).unwrap())
        .execute(&mut *transaction)
        .await
        .unwrap();
    transaction
}

/// Two reset requests of one user at the same time leave one open link.
#[test]
fn crd_5_two_concurrent_reset_requests_of_one_user_leave_one_open_link() {
    let database = TestDatabase::migrated("crd_5_reset_race");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let ada = user();
        store.create_user(&ada, at(0)).await.unwrap();
        let lock = lock_user_row(&pool, ada.id).await;

        let requests: Vec<_> = [2, 3]
            .into_iter()
            .map(|n| {
                let store = store.clone();
                tokio::spawn(async move {
                    let link = link(n, ada.id, ChallengePurpose::PasswordReset);
                    store.replace_user_challenge(&link).await
                })
            })
            .collect();
        commit_when_connections_wait(&pool, lock, 2, &requests).await;
        for request in requests {
            request.await.unwrap().unwrap();
        }

        let mut open = 0;
        for n in [2, 3] {
            let found = store
                .find_user_challenge(
                    &TokenDigest::from_bytes([n; 32]),
                    ChallengePurpose::PasswordReset,
                )
                .await
                .unwrap()
                .unwrap();
            if found.expires_at > at(1) {
                open += 1;
            }
        }
        assert_eq!(open, 1);
    });
}

/// Two forced resets of one user at the same time leave one open link (SES-11, CRD-5).
#[test]
fn ses_11_two_concurrent_forced_resets_of_one_user_leave_one_open_link() {
    let database = TestDatabase::migrated("ses_11_forced_reset_race");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let ada = user();
        store.create_user(&ada, at(0)).await.unwrap();
        let lock = lock_user_row(&pool, ada.id).await;

        let denies: Vec<_> = [2, 3]
            .into_iter()
            .map(|n| {
                let store = store.clone();
                tokio::spawn(async move {
                    let link = link(n, ada.id, ChallengePurpose::PasswordReset);
                    store.replace_challenge(&link).await
                })
            })
            .collect();
        commit_when_connections_wait(&pool, lock, 2, &denies).await;
        for deny in denies {
            deny.await.unwrap().unwrap();
        }

        let mut open = 0;
        for n in [2, 3] {
            let found = store
                .find_user_challenge(
                    &TokenDigest::from_bytes([n; 32]),
                    ChallengePurpose::PasswordReset,
                )
                .await
                .unwrap()
                .unwrap();
            if found.expires_at > at(1) {
                open += 1;
            }
        }
        assert_eq!(open, 1);
    });
}

/// Two email change requests of one user at the same time both succeed, and the second
/// replaces the row of the first.
#[test]
fn crd_6_two_concurrent_email_change_requests_of_one_user_leave_one_pending_row() {
    let database = TestDatabase::migrated("crd_6_change_race");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let ada = user();
        store.create_user(&ada, at(0)).await.unwrap();
        let lock = lock_user_row(&pool, ada.id).await;

        let requests: Vec<_> = [2, 3]
            .into_iter()
            .map(|n| {
                let store = store.clone();
                tokio::spawn(async move {
                    let verify = link(n, ada.id, ChallengePurpose::EmailChangeVerify);
                    let pending = PendingEmailChange {
                        user_id: ada.id,
                        email: Email::new(format!("new{n}@example.com")),
                        verify: verify.id,
                        approve: None,
                        session: None,
                    };
                    store.create_email_change(&pending, &verify, None).await
                })
            })
            .collect();
        commit_when_connections_wait(&pool, lock, 2, &requests).await;
        for request in requests {
            assert_eq!(request.await.unwrap(), Ok(()));
        }

        let mut pending = 0;
        for n in [2, 3] {
            let digest = TokenDigest::from_bytes([n; 32]);
            if store.find_email_change(&digest).await.unwrap().is_some() {
                pending += 1;
            }
        }
        assert_eq!(pending, 1);
    });
}

/// Two `set_user_email` batches of one user at the same time each give the address that
/// its own write replaced (CRD-6, STO-3). Thus one batch gives the first address, and the
/// other batch gives the address of the first batch.
#[test]
fn crd_6_two_concurrent_set_email_batches_give_the_address_that_each_write_replaced() {
    let database = TestDatabase::migrated("crd_6_set_email_race");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let ada = user();
        store.create_user(&ada, at(0)).await.unwrap();
        let lock = lock_user_row(&pool, ada.id).await;

        let calls: Vec<_> = [2, 3]
            .into_iter()
            .map(|n| {
                let store = store.clone();
                tokio::spawn(async move {
                    let email = Email::new(format!("new{n}@example.com"));
                    let written = store.set_user_email(ada.id, &email, at(1)).await;
                    (email, written.unwrap().unwrap().0)
                })
            })
            .collect();
        commit_when_connections_wait(&pool, lock, 2, &calls).await;
        let mut results = Vec::new();
        for call in calls {
            results.push(call.await.unwrap());
        }

        let last = store.find_user(ada.id).await.unwrap().unwrap().email;
        let (first, second) = if Some(&results[0].0) == last.as_ref() {
            (&results[1], &results[0])
        } else {
            (&results[0], &results[1])
        };
        assert_eq!(first.1, ada.email);
        assert_eq!(second.1.as_ref(), Some(&first.0));
    });
}

const SIGN_UP_LOCK: &str = include_str!("../../sql/credentials/pending_sign_up_lock.sql");
const CLAIM: &str = include_str!("../../sql/kernel/challenge_claim.sql");
const VERIFY: &str = include_str!("../../sql/credentials/user_email_verify.sql");

fn sql_time(time: Timestamp) -> time::OffsetDateTime {
    let nanos = i128::from(time.unix_micros()) * 1_000;
    time::OffsetDateTime::from_unix_timestamp_nanos(nanos).unwrap()
}

/// A pending sign-up of `ada@example.com` with the link `n`, at the time `n`.
fn sign_up(n: u8) -> (Challenge, PendingSignUp) {
    let challenge = Challenge {
        user_id: None,
        created_at: at(i64::from(n)),
        ..link(n, user().id, ChallengePurpose::EmailVerification)
    };
    let pending = PendingSignUp {
        email: Email::new("ada@example.com"),
        name: Some(format!("Ada {n}")),
        invitation_digest: None,
        binding_digest: TokenDigest::from_bytes([n; 32]),
    };
    (challenge, pending)
}

/// Waits until a connection waits for a lock, or until `task` ends.
async fn wait_for_a_wait<T>(pool: &sqlx::PgPool, task: &tokio::task::JoinHandle<T>) {
    while !task.is_finished() {
        let waits: i64 = sqlx::query_scalar(include_str!("../sql/lock_waits.sql"))
            .fetch_one(pool)
            .await
            .unwrap();
        if waits >= 1 {
            break;
        }
        tokio::task::yield_now().await;
    }
}

/// Starts the renewal of the sign-up 1 with the sign-up `n`.
fn renew(
    store: &PgStore,
    n: u8,
) -> tokio::task::JoinHandle<Result<bool, pqauth_core::store::StoreError>> {
    let store = store.clone();
    tokio::spawn(async move {
        let (challenge, pending) = sign_up(n);
        let earlier = sign_up(1).0.id;
        store
            .renew_pending_sign_up(earlier, &challenge, &pending)
            .await
    })
}

/// The name and the expiry of the newest sign-up of the address.
async fn newest(store: &PgStore) -> (Option<String>, Timestamp) {
    let ada = Email::new("ada@example.com");
    let found = store.find_newest_pending_sign_up(&ada).await.unwrap();
    let (challenge, pending) = found.unwrap();
    (pending.name, challenge.expires_at)
}

/// A new sign-up and a renewal of the earlier sign-up at the same time: the new sign-up stays.
#[test]
fn crd_4_a_renewal_does_not_replace_a_concurrent_sign_up() {
    let database = TestDatabase::migrated("crd_4_renewal_sign_up_race");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let (first, flow) = sign_up(1);
        store.replace_pending_sign_up(&first, &flow).await.unwrap();
        let mut held = pool.begin().await.unwrap();
        sqlx::query(SIGN_UP_LOCK)
            .bind("ada@example.com")
            .execute(&mut *held)
            .await
            .unwrap();
        let other = store.clone();
        let replaced = tokio::spawn(async move {
            let (challenge, flow) = sign_up(2);
            let written = other.replace_pending_sign_up(&challenge, &flow).await;
            written.map(|()| true)
        });
        wait_for_a_wait(&pool, &replaced).await;
        let tasks = [replaced, renew(&store, 3)];
        commit_when_connections_wait(&pool, held, 2, &tasks).await;
        let [replaced, renewed] = tasks;
        assert_eq!(replaced.await.unwrap(), Ok(true));
        assert_eq!(renewed.await.unwrap(), Ok(false));
        assert_eq!(newest(&store).await, (Some("Ada 2".to_owned()), at(600)));
    });
}

/// A renewal waits for a claim of the link, and then it writes nothing.
#[test]
fn crd_4_a_renewal_writes_nothing_after_a_concurrent_claim_of_the_link() {
    let database = TestDatabase::migrated("crd_4_renewal_claim_race");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let (first, flow) = sign_up(1);
        store.replace_pending_sign_up(&first, &flow).await.unwrap();
        let mut held = pool.begin().await.unwrap();
        sqlx::query(CLAIM)
            .bind(Uuid::parse_str(&first.id.to_string()).unwrap())
            .bind(sql_time(at(2)))
            .execute(&mut *held)
            .await
            .unwrap();
        let tasks = [renew(&store, 3)];
        commit_when_connections_wait(&pool, held, 1, &tasks).await;
        let [renewed] = tasks;
        assert_eq!(renewed.await.unwrap(), Ok(false));
        assert_eq!(newest(&store).await, (Some("Ada 1".to_owned()), at(600)));
    });
}

/// A claim of the link waits for a renewal, and then it fails, because the link ended.
#[test]
fn crd_4_a_claim_of_the_link_fails_after_a_concurrent_renewal() {
    let database = TestDatabase::migrated("crd_4_claim_renewal_race");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let (first, flow) = sign_up(1);
        store.replace_pending_sign_up(&first, &flow).await.unwrap();
        let mut held = pool.begin().await.unwrap();
        sqlx::query(include_str!("../sql/challenge_row_lock.sql"))
            .bind(Uuid::parse_str(&first.id.to_string()).unwrap())
            .execute(&mut *held)
            .await
            .unwrap();
        let renewed = renew(&store, 3);
        wait_for_a_wait(&pool, &renewed).await;
        let other = store.clone();
        let claimed = tokio::spawn(async move { other.claim_challenge(first.id, at(4)).await });
        let tasks = [renewed, claimed];
        commit_when_connections_wait(&pool, held, 2, &tasks).await;
        let [renewed, claimed] = tasks;
        assert_eq!(renewed.await.unwrap(), Ok(true));
        assert_eq!(claimed.await.unwrap(), Ok(false));
        assert_eq!(newest(&store).await, (Some("Ada 3".to_owned()), at(600)));
    });
}

/// A new link of a user waits for a verification of the address, and then it writes nothing.
#[test]
fn crd_4_a_new_link_writes_nothing_after_a_concurrent_verification_of_the_address() {
    let database = TestDatabase::migrated("crd_4_link_verify_race");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let ada = User {
            email_verified_at: None,
            ..user()
        };
        store.create_user(&ada, at(0)).await.unwrap();
        let mut held = pool.begin().await.unwrap();
        sqlx::query(VERIFY)
            .bind(sql_time(at(1)))
            .bind(Uuid::parse_str(&ada.id.to_string()).unwrap())
            .execute(&mut *held)
            .await
            .unwrap();
        let other = store.clone();
        let tasks = [tokio::spawn(async move {
            let link = link(2, ada.id, ChallengePurpose::EmailVerification);
            let email = Email::new("user1@example.com");
            other.renew_verification_link(&link, &email).await
        })];
        commit_when_connections_wait(&pool, held, 1, &tasks).await;
        let [renewed] = tasks;
        assert_eq!(renewed.await.unwrap(), Ok(false));
        let digest = TokenDigest::from_bytes([2; 32]);
        let found = store.find_user_challenge(&digest, ChallengePurpose::EmailVerification);
        assert!(found.await.unwrap().is_none());
    });
}
