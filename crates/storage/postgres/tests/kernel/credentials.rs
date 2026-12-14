//! The races of the batches of the credentials feature on Postgres (CRD-5, CRD-6, STO-3).
//!
//! The test holds the lock of the user row. Each batch then waits when it writes a
//! challenge of the user, after the batch ended or deleted the earlier rows. Then the
//! test commits, and the two batches continue at the same time.

use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore as _};
use pqauth_core::store::TokenDigest;
use pqauth_core::user::{User, UserStore as _};
use pqauth_credentials::store::{CredentialStore as _, PendingEmailChange};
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
