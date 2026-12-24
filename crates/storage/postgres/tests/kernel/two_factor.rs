//! The races of the skip of a known device on Postgres (TFA-5, CRD-5, STO-3).
//!
//! The skip of a sign-in and the batch that ends the skips must not pass each other. One of
//! them waits for the lock of the challenge row. Thus no skip stays after a password reset
//! or a change of a factor.

use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore as _, PendingSignIn};
use pqauth_core::contracts::FactorKind;
use pqauth_core::device::{DeviceStore as _, KnownDevice};
use pqauth_core::session::{AuthMethod, MethodRecord, Strength};
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::{User, UserStore as _};
use pqauth_credentials::store::{CredentialStore as _, StoredPassword};
use pqauth_crypto::mac::Tag;
use pqauth_crypto::password::PasswordHash;
use pqauth_crypto::seal::Sealed;
use pqauth_store_postgres::PgStore;
use pqauth_two_factor::store::{
    FactorRemoval, NewRecoveryCode, StoredTotp, TotpAlgorithm, TotpStatus, TwoFactorStore as _,
};
use pqauth_types::{ChallengeId, DeviceId, Email, EnrollmentId, RecoveryCodeId, Timestamp, UserId};
use sqlx::types::Uuid;

use crate::support::{
    TestDatabase, commit_when_a_connection_waits, commit_when_connections_wait, run,
};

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

fn pending_totp() -> StoredTotp {
    let mut blob = vec![1, 1, 0, 0, 0, 7];
    blob.extend_from_slice(&[5; 56]);
    StoredTotp {
        user_id: user_id(),
        enrollment: EnrollmentId::new(at(0), [1; 10]).unwrap(),
        secret: Sealed::from_bytes(&blob),
        algorithm: TotpAlgorithm::Sha256,
        status: TotpStatus::Pending,
        last_step: None,
        created_at: at(0),
        confirmed_at: None,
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
    let totp = pending_totp();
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
        identity: None,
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

/// A batch that changes a factor of the user.
#[derive(Debug, Clone, Copy)]
enum Change {
    Activate,
    Import,
    Delete,
    DeleteEnrollment,
    Remove,
    ReplaceCodes,
}

/// The factor of an import: active, with no accepted step.
fn imported() -> StoredTotp {
    StoredTotp {
        status: TotpStatus::Active,
        confirmed_at: Some(at(0)),
        ..pending_totp()
    }
}

fn codes() -> Vec<NewRecoveryCode> {
    let code = |n: u8| NewRecoveryCode {
        id: RecoveryCodeId::new(at(0), [n; 10]).unwrap(),
        mac: Tag::new(1, [n; 32]),
        created_at: at(0),
    };
    vec![code(1), code(2)]
}

impl Change {
    /// Writes the user, and the factor that the batch changes.
    async fn given(self, store: &PgStore) {
        let ada = User {
            id: user_id(),
            email: None,
            email_verified_at: None,
            name: None,
        };
        store.create_user(&ada, at(0)).await.unwrap();
        let written = match self {
            Self::Import => Ok(true),
            Self::Activate => store.write_pending_totp(&pending_totp()).await,
            Self::Delete | Self::DeleteEnrollment | Self::Remove | Self::ReplaceCodes => {
                store.import_totp(&imported(), &[]).await
            }
        };
        assert_eq!(written, Ok(true));
    }

    async fn run(self, store: PgStore) -> Result<bool, StoreError> {
        let totp = pending_totp();
        match self {
            Self::Activate => {
                let codes = codes();
                let activated = store.activate_totp(&totp, 1, at(0), at(-600), &codes);
                activated.await
            }
            Self::Import => store.import_totp(&imported(), &codes()).await,
            Self::Delete => store.delete_totp(user_id()).await,
            Self::DeleteEnrollment => store.delete_enrollment(user_id(), totp.enrollment).await,
            Self::Remove => store.remove_factors(user_id(), at(2)).await,
            Self::ReplaceCodes => store.replace_recovery_codes(user_id(), &codes()).await,
        }
    }
}

/// Each batch that changes a factor also changes the challenges and the devices of the user.
/// Thus it waits for the lock of the user row, and the batches of one user run one after the
/// other.
#[test]
fn tfa_4_each_change_of_a_factor_waits_for_the_lock_of_the_user() {
    let mut passed = Vec::new();
    for change in [
        Change::Activate,
        Change::Import,
        Change::Delete,
        Change::DeleteEnrollment,
        Change::Remove,
        Change::ReplaceCodes,
    ] {
        let database = TestDatabase::migrated("tfa_4_user_lock");
        run(async {
            let pool = database.pool().await;
            let store = PgStore::new(pool.clone());
            change.given(&store).await;
            let sql = include_str!("../../sql/kernel/user_sessions_lock.sql");
            let held = lock_row(&pool, sql, user_id().to_string()).await;
            let task = tokio::spawn(change.run(store));
            let waits = loop {
                let waits: i64 = sqlx::query_scalar(include_str!("../sql/lock_waits.sql"))
                    .fetch_one(&pool)
                    .await
                    .unwrap();
                if waits >= 1 || task.is_finished() {
                    break waits;
                }
                tokio::task::yield_now().await;
            };
            if waits == 0 {
                passed.push(change);
            }
            held.commit().await.unwrap();
            assert_eq!(task.await.unwrap(), Ok(true), "{change:?}");
        });
    }
    assert!(passed.is_empty(), "these batches did not wait: {passed:?}");
}

/// A removal finds no factor, and an import of a factor then starts. The import waits for
/// the removal. Thus the removal does not delete the new recovery codes.
#[test]
fn tfa_3_tfa_4_an_import_during_a_removal_keeps_its_recovery_codes() {
    let database = TestDatabase::migrated("tfa_4_import_race");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        Change::Import.given(&store).await;
        // The test does the steps of the removal. The import starts after the second step.
        let step = async |removal: &mut sqlx::PgConnection, sql: &'static str| {
            sqlx::query(sql)
                .bind(Uuid::parse_str(&user_id().to_string()).unwrap())
                .execute(removal)
                .await
                .unwrap();
        };
        let lock = include_str!("../../sql/kernel/user_sessions_lock.sql");
        let mut removal = lock_row(&pool, lock, user_id().to_string()).await;
        step(
            &mut removal,
            include_str!("../../sql/two_factor/totp_delete.sql"),
        )
        .await;
        let import = tokio::spawn(Change::Import.run(store.clone()));
        while !import.is_finished() {
            let waits: i64 = sqlx::query_scalar(include_str!("../sql/lock_waits.sql"))
                .fetch_one(&pool)
                .await
                .unwrap();
            if waits >= 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
        step(
            &mut removal,
            include_str!("../../sql/two_factor/recovery_codes_delete.sql"),
        )
        .await;
        removal.commit().await.unwrap();

        assert_eq!(import.await.unwrap(), Ok(true));
        assert!(store.find_totp(user_id()).await.unwrap().is_some());
        assert_eq!(store.count_recovery_codes(user_id()).await, Ok(2));
    });
}

/// The removal of TOTP and the removal of the choice start at the same time, and each one waits
/// for the lock of the user. Each batch examines the other factor after the lock. Thus the second
/// batch sees the result of the first one, and the user keeps one factor (PKY-12, TFA-8).
#[test]
fn pky_12_tfa_8_two_removals_of_the_two_factors_at_the_same_time_leave_one() {
    let database = TestDatabase::migrated("pky_12_last_factor");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        Change::Delete.given(&store).await;
        let enabled = store.enable_passkey_factor(user_id(), at(1), &[]).await;
        assert!(enabled.is_ok(), "{enabled:?}");
        let sql = include_str!("../../sql/kernel/user_sessions_lock.sql");
        let held = lock_row(&pool, sql, user_id().to_string()).await;
        let totp = {
            let store = store.clone();
            tokio::spawn(async move { store.delete_totp_if_passkey_factor(user_id()).await })
        };
        let choice = {
            let store = store.clone();
            tokio::spawn(async move { store.disable_passkey_factor_if_totp(user_id()).await })
        };
        let tasks = [totp, choice];
        commit_when_connections_wait(&pool, held, 2, &tasks).await;
        let mut results = Vec::new();
        for task in tasks {
            results.push(task.await.unwrap().unwrap());
        }
        let removed = results.iter().filter(|r| **r == FactorRemoval::Removed);
        assert_eq!(removed.count(), 1, "{results:?}");
        assert!(results.contains(&FactorRemoval::LastFactor), "{results:?}");
        let totp = store.find_totp(user_id()).await.unwrap().is_some();
        let choice = store.has_passkey_factor(user_id()).await.unwrap();
        assert!(totp != choice, "TOTP: {totp}, choice: {choice}");
    });
}
