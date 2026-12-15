//! The races of the skip of a known device on Postgres (TFA-5, CRD-5, STO-3).
//!
//! The skip of a sign-in and the batch that ends the skips must not pass each other. One of
//! them waits for the lock of the challenge row. Thus no skip stays after a password reset
//! or a change of a factor.

use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore as _, PendingSignIn};
use pqauth_core::contracts::FactorKind;
use pqauth_core::device::{DeviceStore as _, KnownDevice};
use pqauth_core::session::{AuthMethod, MethodRecord, Strength};
use pqauth_core::store::TokenDigest;
use pqauth_core::user::{User, UserStore as _};
use pqauth_credentials::store::{CredentialStore as _, StoredPassword};
use pqauth_crypto::password::PasswordHash;
use pqauth_crypto::seal::Sealed;
use pqauth_store_postgres::PgStore;
use pqauth_two_factor::store::{StoredTotp, TotpAlgorithm, TotpStatus, TwoFactorStore as _};
use pqauth_types::{ChallengeId, DeviceId, Email, EnrollmentId, Timestamp, UserId};
use sqlx::types::Uuid;

use crate::support::{TestDatabase, commit_when_a_connection_waits, run};

fn at(seconds: i64) -> Timestamp {
    Timestamp::from_unix_micros(1_796_460_191_000_000 + seconds * 1_000_000).unwrap()
}

fn user_id() -> UserId {
    UserId::new(at(0), [1; 10]).unwrap()
}

fn challenge(n: u8, purpose: ChallengePurpose) -> Challenge {
    Challenge {
        id: ChallengeId::new(at(0), [n; 10]).unwrap(),
        purpose,
        user_id: Some(user_id()),
        secret_digest: None,
        attempts: 0,
        max_attempts: 5,
        created_at: at(0),
        expires_at: at(600),
        consumed_at: None,
        denied_after_sign_in: None,
    }
}

fn device() -> KnownDevice {
    KnownDevice {
        id: DeviceId::new(at(0), [1; 10]).unwrap(),
        user_id: user_id(),
        token_digest: TokenDigest::from_bytes([2; 32]),
        label: None,
        ip: None,
        created_at: at(0),
        last_used_at: at(0),
        expires_at: at(3600),
        // An earlier skip. Thus each batch must wait for the lock of the device row.
        skip_second_factor_until: Some(at(300)),
    }
}

/// A user with an active factor, a known device and a completed second-factor sign-in.
/// Gives the identifier of the sign-in.
async fn given_sign_in(store: &PgStore) -> ChallengeId {
    let ada = User {
        id: user_id(),
        email: Some(Email::new(String::from("user1@example.com"))),
        email_verified_at: Some(at(0)),
        name: None,
    };
    store.create_user(&ada, at(0)).await.unwrap();
    let mut blob = vec![1, 1, 0, 0, 0, 7];
    blob.extend_from_slice(&[5; 56]);
    let totp = StoredTotp {
        user_id: ada.id,
        enrollment: EnrollmentId::new(at(0), [1; 10]).unwrap(),
        secret: Sealed::from_bytes(&blob),
        algorithm: TotpAlgorithm::Sha256,
        status: TotpStatus::Pending,
        last_step: None,
        created_at: at(0),
        confirmed_at: None,
    };
    store.write_pending_totp(&totp).await.unwrap();
    let activated = store.activate_totp(&totp, 1, at(0), at(-600), &[]).await;
    assert_eq!(activated, Ok(true));
    store.create_device(&device()).await.unwrap();
    let sign_in = challenge(1, ChallengePurpose::SignInPending);
    let pending = PendingSignIn {
        first: MethodRecord {
            method: AuthMethod::Password,
            strength: Strength::Symmetric,
            at: at(0),
        },
        persistent: true,
        known_device: None,
        binding_digest: TokenDigest::from_bytes([3; 32]),
        factors: vec![FactorKind::Totp],
    };
    store
        .create_pending_sign_in(&sign_in, &pending)
        .await
        .unwrap();
    assert_eq!(store.claim_challenge(sign_in.id, at(1)).await, Ok(true));
    sign_in.id
}

/// Starts a transaction that holds the lock of the row with the identifier `id`.
async fn lock_row(
    pool: &sqlx::PgPool,
    sql: &'static str,
    id: String,
) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut transaction = pool.begin().await.unwrap();
    sqlx::query(sql)
        .bind(Uuid::parse_str(&id).unwrap())
        .execute(&mut *transaction)
        .await
        .unwrap();
    transaction
}

/// The batch that ends the skips.
#[derive(Debug, Clone, Copy)]
enum Batch {
    Reset,
    RemoveFactor,
}

impl Batch {
    async fn run(self, store: PgStore) {
        match self {
            Self::Reset => {
                let password = StoredPassword {
                    hash: PasswordHash::from_phc("$argon2id$hash"),
                    pepper_version: None,
                    reset_required_at: None,
                    updated_at: at(2),
                };
                let link = challenge(9, ChallengePurpose::PasswordReset).id;
                let done = store.complete_password_reset(link, user_id(), &password, at(2));
                assert!(done.await.unwrap().is_some());
            }
            Self::RemoveFactor => {
                assert_eq!(store.delete_totp(user_id()).await, Ok(true));
            }
        }
    }
}

/// Runs `batch` and the skip of a completed sign-in at the same time, in the two sequences.
async fn no_skip_stays(database: &TestDatabase, batch: Batch, batch_first: bool) {
    let pool = database.pool().await;
    let store = PgStore::new(pool.clone());
    let sign_in = given_sign_in(&store).await;
    store
        .create_challenge(&challenge(9, ChallengePurpose::PasswordReset))
        .await
        .unwrap();
    let skip = {
        let store = store.clone();
        async move {
            store
                .set_device_skip(user_id(), device().id, sign_in, at(400))
                .await
        }
    };
    // The lock of the device row stops the first call after it locked the challenge row.
    // The second call then waits for the challenge row.
    let device_row = include_str!("../sql/device_row_lock.sql");
    let lock = lock_row(&pool, device_row, device().id.to_string()).await;
    let (first, second) = if batch_first {
        let first = tokio::spawn(batch.run(store.clone()));
        wait_for(&pool, 1, &first).await;
        (
            first,
            tokio::spawn(async move {
                let _: bool = skip.await.unwrap();
            }),
        )
    } else {
        let first = tokio::spawn(async move {
            let _: bool = skip.await.unwrap();
        });
        wait_for(&pool, 1, &first).await;
        (first, tokio::spawn(batch.run(store.clone())))
    };
    wait_for(&pool, 2, &second).await;
    commit_when_a_connection_waits(&pool, lock, &first).await;
    first.await.unwrap();
    second.await.unwrap();
    let devices = store.list_devices(user_id(), at(3)).await.unwrap();
    assert!(
        devices.iter().all(|d| d.skip_second_factor_until.is_none()),
        "{batch:?}, {batch_first}: {devices:?}"
    );
}

/// Waits until `count` connections wait for a lock, or until `task` ends with no wait.
async fn wait_for(pool: &sqlx::PgPool, count: i64, task: &tokio::task::JoinHandle<()>) {
    while !task.is_finished() {
        let waits: i64 = sqlx::query_scalar(include_str!("../sql/lock_waits.sql"))
            .fetch_one(pool)
            .await
            .unwrap();
        if waits >= count {
            return;
        }
        tokio::task::yield_now().await;
    }
}

#[test]
fn tfa_5_no_skip_stays_after_a_password_reset_at_the_same_time() {
    for batch_first in [true, false] {
        let database = TestDatabase::migrated("tfa_5_reset_race");
        run(no_skip_stays(&database, Batch::Reset, batch_first));
    }
}

#[test]
fn tfa_5_no_skip_stays_after_a_change_of_a_factor_at_the_same_time() {
    for batch_first in [true, false] {
        let database = TestDatabase::migrated("tfa_5_factor_race");
        run(no_skip_stays(&database, Batch::RemoveFactor, batch_first));
    }
}

/// The browser of the sign-in is new: its device row comes after the batch started. The
/// skip waits for the batch, and then it finds the mark on the challenge.
#[test]
fn tfa_5_a_skip_on_a_new_device_waits_for_the_password_reset() {
    let database = TestDatabase::migrated("tfa_5_new_device_race");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let sign_in = given_sign_in(&store).await;
        // The test does the steps of the batch. It deletes the devices before the new device.
        let mut batch = pool.begin().await.unwrap();
        for (sql, id) in [
            (
                include_str!("../sql/challenge_mark_denied.sql"),
                sign_in.to_string(),
            ),
            (
                include_str!("../../sql/kernel/devices_delete.sql"),
                user_id().to_string(),
            ),
        ] {
            sqlx::query(sql)
                .bind(Uuid::parse_str(&id).unwrap())
                .execute(&mut *batch)
                .await
                .unwrap();
        }
        let new = KnownDevice {
            id: DeviceId::new(at(1), [4; 10]).unwrap(),
            token_digest: TokenDigest::from_bytes([4; 32]),
            skip_second_factor_until: None,
            ..device()
        };
        store.create_device(&new).await.unwrap();
        let skip = {
            let store = store.clone();
            tokio::spawn(async move {
                store
                    .set_device_skip(user_id(), new.id, sign_in, at(400))
                    .await
            })
        };
        commit_when_a_connection_waits(&pool, batch, &skip).await;
        assert_eq!(skip.await.unwrap(), Ok(false));
    });
}
