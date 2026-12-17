//! The sequence of the locks of the batches on Postgres (STO-3).
//!
//! A batch locks the user row before it locks a challenge, a pending email change or a
//! session of the user. Two batches with different sequences can wait for each other. Then
//! the database aborts one of them.
//!
//! Each test holds the row of the challenge 1. The first batch locks the user row, and then
//! it waits for the challenge 1. The second batch then starts and waits too. At the release
//! of the challenge 1, the first batch locks the other rows of the user. If the second batch
//! holds one of these rows, the two batches wait for each other.

use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore as _, PendingSignIn};
use pqauth_core::contracts::FactorKind;
use pqauth_core::session::{
    AuthMethod, MethodRecord, Session, SessionRows, SessionStore as _, Strength,
};
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::{User, UserStore as _};
use pqauth_store_postgres::PgStore;
use pqauth_types::{ChallengeId, Email, SessionId, Timestamp, UserId};
use sqlx::PgPool;
use sqlx::types::Uuid;

use crate::support::{TestDatabase, commit_when_connections_wait, run};

fn at(seconds: i64) -> Timestamp {
    Timestamp::from_unix_micros(1_796_460_191_000_000 + seconds * 1_000_000).unwrap()
}

fn session_id() -> SessionId {
    SessionId::new(at(0), [1; 10]).unwrap()
}

fn challenge(n: u8, user: UserId, purpose: ChallengePurpose) -> Challenge {
    Challenge {
        id: ChallengeId::new(at(0), [n; 10]).unwrap(),
        purpose,
        user_id: Some(user),
        secret_digest: Some(TokenDigest::from_bytes([n; 32])),
        attempts: 0,
        max_attempts: 5,
        created_at: at(0),
        expires_at: at(600),
        consumed_at: None,
        denied_after_sign_in: None,
    }
}

/// The user and the session 1. Each test writes the challenge 1, which the first batch waits
/// for. A statement that changes many challenges locks them in the sequence of the inserts.
struct World {
    pool: PgPool,
    store: PgStore,
    user: UserId,
}

impl World {
    async fn new(database: &TestDatabase) -> Self {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let ada = User {
            id: UserId::new(at(0), [1; 10]).unwrap(),
            email: Some(Email::new("ada@example.com")),
            email_verified_at: Some(at(0)),
            name: None,
        };
        store.create_user(&ada, at(0)).await.unwrap();
        let rows = SessionRows {
            session: Session {
                id: session_id(),
                user_id: ada.id,
                created_at: at(0),
                last_seen_at: at(0),
                idle_expires_at: at(600),
                absolute_expires_at: at(3600),
                authenticated_at: at(0),
                assurance: 1,
                fresh_assurance: 1,
                classical: false,
                persistent: true,
                ip: None,
                user_agent: None,
            },
            token_digest: TokenDigest::from_bytes([1; 32]),
            methods: vec![MethodRecord {
                method: AuthMethod::Password,
                strength: Strength::Symmetric,
                at: at(0),
            }],
        };
        store.create_session(&rows).await.unwrap();
        Self {
            pool,
            store,
            user: ada.id,
        }
    }

    /// Writes the challenge `n` of the user.
    async fn given(&self, n: u8, purpose: ChallengePurpose) -> Challenge {
        let row = challenge(n, self.user, purpose);
        self.store.create_challenge(&row).await.unwrap();
        row
    }

    /// Runs `first` until it waits for the challenge 1. Then runs `second` until it waits
    /// too. Then releases the challenge 1, and gives the two results.
    async fn race<A: Send + 'static, B: Send + 'static>(
        &self,
        first: impl Future<Output = A> + Send + 'static,
        second: impl Future<Output = B> + Send + 'static,
    ) -> (A, B) {
        let id = ChallengeId::new(at(0), [1; 10]).unwrap();
        let mut held = self.pool.begin().await.unwrap();
        sqlx::query(include_str!("../sql/challenge_row_lock.sql"))
            .bind(Uuid::parse_str(&id.to_string()).unwrap())
            .execute(&mut *held)
            .await
            .unwrap();
        let first = tokio::spawn(first);
        loop {
            let waits: i64 = sqlx::query_scalar(include_str!("../sql/lock_waits.sql"))
                .fetch_one(&self.pool)
                .await
                .unwrap();
            if waits >= 1 {
                break;
            }
            assert!(!first.is_finished(), "the first batch must wait");
            tokio::task::yield_now().await;
        }
        let second = [tokio::spawn(second)];
        commit_when_connections_wait(&self.pool, held, 2, &second).await;
        let [second] = second;
        (first.await.unwrap(), second.await.unwrap())
    }

    /// The batch of a call of `set_email`. It gives the count of the deleted sessions.
    fn set_email(
        &self,
    ) -> impl Future<Output = Result<Option<usize>, StoreError>> + Send + 'static {
        let (store, user) = (self.store.clone(), self.user);
        async move {
            let email = Email::new("new@example.com");
            let written = store.set_user_email(user, &email, at(5)).await?;
            Ok(written.map(|(_, revoked)| revoked.len()))
        }
    }

    async fn email(&self) -> Option<Email> {
        let user = self.store.find_user(self.user).await.unwrap().unwrap();
        user.email
    }
}

/// The request of a new reset link ends the earlier link, and then the insert of the new link
/// locks the user row.
#[test]
fn crd_5_a_reset_request_and_a_change_of_the_address_do_not_block_each_other() {
    let database = TestDatabase::migrated("crd_5_request_lock");
    run(async {
        let world = World::new(&database).await;
        world.given(1, ChallengePurpose::EmailVerification).await;
        world.given(2, ChallengePurpose::PasswordReset).await;
        let link = Challenge {
            created_at: at(5),
            ..challenge(3, world.user, ChallengePurpose::PasswordReset)
        };
        let (store, id) = (world.store.clone(), link.id);
        let request = async move { store.replace_challenge(&link).await };

        let (changed, requested) = world.race(world.set_email(), request).await;
        assert_eq!(changed, Ok(Some(1)));
        assert_eq!(requested, Ok(()));
        assert_eq!(world.email().await, Some(Email::new("new@example.com")));
        let claimed = world.store.claim_challenge(id, at(6)).await;
        assert_eq!(claimed, Ok(true));
    });
}

/// The request of an email sign-in ends the earlier sign-in of the address, and then the
/// insert of the new one locks the user row.
#[cfg(feature = "passwordless")]
#[test]
fn pwl_1_an_email_sign_in_and_a_change_of_the_address_do_not_block_each_other() {
    use pqauth_passwordless::store::{PasswordlessStore as _, PendingEmailSignIn};

    let database = TestDatabase::migrated("pwl_1_request_lock");
    run(async {
        let world = World::new(&database).await;
        world.given(1, ChallengePurpose::EmailVerification).await;
        let pending = PendingEmailSignIn {
            email: Email::new("ada@example.com"),
            name: None,
            persistent: true,
            binding_digest: TokenDigest::from_bytes([9; 32]),
            code: None,
        };
        let sign_in = |n| challenge(n, world.user, ChallengePurpose::EmailSignIn);
        let earlier = sign_in(2);
        let replaced = world.store.replace_email_sign_in(&earlier, &pending);
        assert_eq!(replaced.await, Ok(()));
        let (store, next) = (world.store.clone(), sign_in(3));
        let request = async move { store.replace_email_sign_in(&next, &pending).await };

        let (changed, requested) = world.race(world.set_email(), request).await;
        assert_eq!(changed, Ok(Some(1)));
        assert_eq!(requested, Ok(()));
        assert_eq!(world.email().await, Some(Email::new("new@example.com")));
    });
}

/// The request of a step-up link locks the user row and the session, and then it writes the
/// link. The completion does the same before it claims the link. The change of the address
/// comes first, and it ends the session. Thus neither of the two applies.
#[cfg(feature = "passwordless")]
#[test]
fn ses_5_a_step_up_link_and_a_change_of_the_address_do_not_block_each_other() {
    use pqauth_core::session::Rotation;
    use pqauth_passwordless::store::PasswordlessStore as _;

    for complete in [false, true] {
        let database = TestDatabase::migrated(&format!("ses_5_step_up_lock_{complete}"));
        run(async {
            let world = World::new(&database).await;
            world.given(1, ChallengePurpose::EmailVerification).await;
            let email = Email::new("ada@example.com");
            let link = challenge(2, world.user, ChallengePurpose::StepUp);
            let written = world.store.replace_step_up(&link, session_id(), &email);
            assert_eq!(written.await, Ok(true));
            let digest = TokenDigest::from_bytes([1; 32]);
            let found = world.store.find_session(&digest, at(5)).await.unwrap();
            let (session, _) = found.unwrap();
            let rotation = Rotation {
                new_digest: TokenDigest::from_bytes([50; 32]),
                authenticated_at: at(5),
                assurance: 1,
                fresh_assurance: 1,
                classical: false,
                method: None,
            };
            let store = world.store.clone();
            let next = challenge(3, world.user, ChallengePurpose::StepUp);
            let step_up = async move {
                if complete {
                    store
                        .complete_step_up(link.id, &session, &digest, &rotation, at(5))
                        .await
                } else {
                    store.replace_step_up(&next, session.id, &email).await
                }
            };

            let (changed, applied) = world.race(world.set_email(), step_up).await;
            assert_eq!(changed, Ok(Some(1)));
            assert_eq!(applied, Ok(false));
        });
    }
}

/// The request of an email code locks the user row, and then the challenge of the sign-in or the
/// session of the step-up. The change of the address comes first. Thus no code is written for
/// the earlier address.
#[cfg(feature = "passwordless")]
#[test]
fn tfa_6_an_email_code_and_a_change_of_the_address_do_not_block_each_other() {
    use pqauth_crypto::mac::Tag;
    use pqauth_passwordless::store::{PasswordlessStore as _, StoredCode};

    for step_up in [false, true] {
        let database = TestDatabase::migrated(&format!("tfa_6_code_lock_{step_up}"));
        run(async {
            let world = World::new(&database).await;
            world.given(1, ChallengePurpose::EmailVerification).await;
            let sign_in = world.given(2, ChallengePurpose::SignInPending).await;
            let code = StoredCode {
                email: Email::new("ada@example.com"),
                code: Tag::new(1, [1; 32]),
                expires_at: at(600),
            };
            let (store, user) = (world.store.clone(), world.user);
            let next = challenge(3, user, ChallengePurpose::StepUp);
            let request = async move {
                if step_up {
                    store.replace_step_up_code(&next, session_id(), &code).await
                } else {
                    store
                        .replace_sign_in_code(sign_in.id, user, &code, at(5))
                        .await
                }
            };

            let (changed, written) = world.race(world.set_email(), request).await;
            assert_eq!(changed, Ok(Some(1)));
            assert_eq!(written, Ok(false));
        });
    }
}

/// An explicit link of an identity locks the session, and then the insert of the identity
/// locks the user row. The change of the address deletes the session. Thus no link occurs.
#[cfg(feature = "oauth-client")]
#[test]
fn oac_5_a_link_and_a_change_of_the_address_do_not_block_each_other() {
    use pqauth_oauth_client::store::{Identity, LinkGuard, OAuthClientStore as _};
    use pqauth_types::IdentityId;

    let database = TestDatabase::migrated("oac_5_link_lock");
    run(async {
        let world = World::new(&database).await;
        world.given(1, ChallengePurpose::EmailVerification).await;
        let identity = Identity {
            id: IdentityId::new(at(0), [1; 10]).unwrap(),
            user_id: world.user,
            provider: String::from("github"),
            subject: String::from("1"),
            email: None,
            email_verified: false,
            tokens: None,
            created_at: at(0),
            updated_at: at(0),
        };
        let store = world.store.clone();
        let link = async move {
            let guard = LinkGuard::Session(session_id());
            store.link_identity(&identity, &[], guard).await
        };

        let (changed, linked) = world.race(world.set_email(), link).await;
        assert_eq!(changed, Ok(Some(1)));
        assert_eq!(linked, Ok(false));
        let identities = world.store.list_identities(world.user).await.unwrap();
        assert_eq!(identities, []);
    });
}

/// ADM-4, SES-11: the write of a device confirmation waits for a change of the address. Thus the
/// read after the write finds the new address, and the kernel sends no link to the old one.
#[test]
fn ses_11_a_device_confirmation_waits_for_a_change_of_the_address() {
    let database = TestDatabase::migrated("ses_11_confirmation_lock");
    run(async {
        let world = World::new(&database).await;
        world.given(1, ChallengePurpose::PasswordReset).await;
        let (store, user) = (world.store.clone(), world.user);
        let confirmation = async move {
            let row = challenge(2, user, ChallengePurpose::DeviceConfirmation);
            let pending = PendingSignIn {
                first: MethodRecord {
                    method: AuthMethod::Password,
                    strength: Strength::Symmetric,
                    at: at(0),
                },
                persistent: true,
                known_device: None,
                binding_digest: TokenDigest::from_bytes([3; 32]),
                factors: vec![FactorKind::DeviceConfirmation],
                identity: None,
            };
            store.create_pending_sign_in(&row, &pending).await.unwrap();
            store.find_user(user).await.unwrap().unwrap().email
        };
        let (changed, read) = world.race(world.set_email(), confirmation).await;
        assert!(matches!(changed, Ok(Some(_))), "{changed:?}");
        assert_eq!(read, Some(Email::new("new@example.com")));
    });
}

/// A deletion of the user waits for a change of the address, and then it applies. The change
/// writes the user row that the deletion locks.
#[test]
fn sto_19_a_deletion_of_the_user_applies_after_a_change_of_the_address() {
    let database = TestDatabase::migrated("sto_19_delete_email");
    run(async {
        let world = World::new(&database).await;
        world.given(2, ChallengePurpose::EmailVerification).await;
        world.given(1, ChallengePurpose::EmailVerification).await;
        let (store, user) = (world.store.clone(), world.user);
        let delete = async move { store.delete_user(user, at(5)).await };

        let (changed, deleted) = world.race(world.set_email(), delete).await;
        assert_eq!(changed, Ok(Some(1)));
        assert_eq!(deleted, Ok(true));
        assert_eq!(world.store.find_user(world.user).await, Ok(None));
    });
}

/// The skip of a known device locks the challenge, and then the device. A deletion of the
/// user must lock the challenges before it deletes the devices.
#[test]
fn tfa_5_sto_19_a_deletion_of_the_user_and_a_skip_do_not_block_each_other() {
    use pqauth_core::challenge::PendingSignIn;
    use pqauth_core::contracts::FactorKind;
    use pqauth_core::device::{DeviceStore as _, KnownDevice};
    use pqauth_types::DeviceId;

    let database = TestDatabase::migrated("tfa_5_delete_lock");
    run(async {
        let world = World::new(&database).await;
        let device = KnownDevice {
            id: DeviceId::new(at(0), [1; 10]).unwrap(),
            user_id: world.user,
            token_digest: TokenDigest::from_bytes([1; 32]),
            label: None,
            ip: None,
            created_at: at(0),
            last_used_at: at(0),
            expires_at: at(3600),
            skip_second_factor_until: None,
        };
        world.store.create_device(&device).await.unwrap();
        // The deletion waits for the challenge 1 before it marks the challenge 2.
        world.given(1, ChallengePurpose::SignInPending).await;
        let sign_in = challenge(2, world.user, ChallengePurpose::SignInPending);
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
        let created = world.store.create_pending_sign_in(&sign_in, &pending);
        created.await.unwrap();
        let claimed = world.store.claim_challenge(sign_in.id, at(1)).await;
        assert_eq!(claimed, Ok(true));
        let (store, user) = (world.store.clone(), world.user);
        let delete = async move { store.delete_user(user, at(5)).await };
        let store = world.store.clone();
        let skip = async move {
            store
                .set_device_skip(user, device.id, sign_in.id, at(400))
                .await
        };

        let (deleted, skipped) = world.race(delete, skip).await;
        assert_eq!(deleted, Ok(true));
        assert_eq!(skipped, Ok(true));
        assert_eq!(world.store.find_user(world.user).await, Ok(None));
        let devices = world.store.list_devices(world.user, at(5)).await.unwrap();
        assert!(devices.is_empty());
    });
}

/// A sign-in on a known device writes its session while a batch deletes the sessions and the
/// devices of the user (SES-11). The kernel reads the device again after the write.
#[cfg(feature = "credentials")]
mod session_write {
    use pqauth_core::device::{DeviceStore as _, KnownDevice};
    use pqauth_credentials::store::{CredentialStore as _, StoredPassword};
    use pqauth_crypto::password::PasswordHash;
    use pqauth_types::DeviceId;

    use super::*;

    const DEVICE: [u8; 32] = [7; 32];

    /// A world with a known device and the open reset link 1.
    async fn world(database: &TestDatabase) -> World {
        let world = World::new(database).await;
        let device = KnownDevice {
            id: DeviceId::new(at(0), [1; 10]).unwrap(),
            user_id: world.user,
            token_digest: TokenDigest::from_bytes(DEVICE),
            label: None,
            ip: None,
            created_at: at(0),
            last_used_at: at(0),
            expires_at: at(3600),
            skip_second_factor_until: Some(at(400)),
        };
        world.store.create_device(&device).await.unwrap();
        world.given(1, ChallengePurpose::PasswordReset).await;
        world
    }

    /// The batch of a password reset. It gives the count of the deleted sessions.
    fn reset(
        world: &World,
    ) -> impl Future<Output = Result<Option<usize>, StoreError>> + Send + 'static {
        let (store, user) = (world.store.clone(), world.user);
        async move {
            let link = ChallengeId::new(at(0), [1; 10]).unwrap();
            let password = StoredPassword {
                hash: PasswordHash::from_phc("$argon2id$hash"),
                pepper_version: None,
                updated_at: at(5),
                reset_required_at: None,
            };
            let done = store.complete_password_reset(link, user, &password, at(5));
            Ok(done.await?.map(|reset| reset.revoked.len()))
        }
    }

    fn rows(user: UserId) -> SessionRows {
        SessionRows {
            session: Session {
                id: SessionId::new(at(0), [2; 10]).unwrap(),
                user_id: user,
                created_at: at(0),
                last_seen_at: at(0),
                idle_expires_at: at(600),
                absolute_expires_at: at(3600),
                authenticated_at: at(0),
                assurance: 1,
                fresh_assurance: 1,
                classical: false,
                persistent: true,
                ip: None,
                user_agent: None,
            },
            token_digest: TokenDigest::from_bytes([2; 32]),
            methods: Vec::new(),
        }
    }

    /// The reset comes first. The write of the session waits for its commit. Thus the next
    /// read of the device finds no row, and the kernel deletes the session.
    #[test]
    fn ses_11_the_write_of_a_session_waits_for_a_password_reset() {
        let database = TestDatabase::migrated("ses_11_reset_first");
        run(async {
            let world = world(&database).await;
            let (store, user) = (world.store.clone(), world.user);
            let sign_in = async move {
                store.create_session(&rows(user)).await?;
                let digest = TokenDigest::from_bytes(DEVICE);
                let device = store.find_device(user, &digest, at(5)).await?;
                Ok::<_, StoreError>(device.is_some())
            };

            let (reset, known) = world.race(reset(&world), sign_in).await;
            assert_eq!(reset, Ok(Some(1)));
            assert_eq!(known, Ok(false));
        });
    }

    /// The write of the session comes first. The reset waits for its commit, and then it
    /// also deletes the new session.
    #[test]
    fn ses_11_a_password_reset_waits_for_the_write_of_a_session() {
        let database = TestDatabase::migrated("ses_11_session_first");
        run(async {
            let world = world(&database).await;
            // An insert with the same token digest stops the write after it locked the user.
            let mut held = world.pool.begin().await.unwrap();
            let time = |seconds| {
                let micros = i128::from(at(seconds).unix_micros());
                time::OffsetDateTime::from_unix_timestamp_nanos(micros * 1000).unwrap()
            };
            let uuid = |id: String| Uuid::parse_str(&id).unwrap();
            let other = SessionId::new(at(0), [3; 10]).unwrap();
            sqlx::query(include_str!("../sql/session_insert.sql"))
                .bind(uuid(other.to_string()))
                .bind(uuid(world.user.to_string()))
                .bind([2_u8; 32].as_slice())
                .bind(time(0))
                .bind(time(600))
                .execute(&mut *held)
                .await
                .unwrap();
            let (store, user) = (world.store.clone(), world.user);
            let write = tokio::spawn(async move { store.create_session(&rows(user)).await });
            wait_for_locks(&world.pool, 1, &write).await;
            let reset = tokio::spawn(reset(&world));
            wait_for_locks(&world.pool, 2, &reset).await;
            held.rollback().await.unwrap();

            assert_eq!(write.await.unwrap(), Ok(()));
            assert_eq!(reset.await.unwrap(), Ok(Some(2)));
            let sessions = world.store.list_sessions(world.user, at(5)).await.unwrap();
            assert_eq!(sessions, []);
        });
    }

    /// Waits until `count` connections wait for a lock, or until `task` ends.
    async fn wait_for_locks<T>(pool: &PgPool, count: i64, task: &tokio::task::JoinHandle<T>) {
        while !task.is_finished() {
            let waits: i64 = sqlx::query_scalar(include_str!("../sql/lock_waits.sql"))
                .fetch_one(pool)
                .await
                .unwrap();
            if waits >= count {
                break;
            }
            tokio::task::yield_now().await;
        }
    }
}

#[cfg(feature = "credentials")]
mod credentials {
    use pqauth_credentials::store::{
        CredentialStore as _, EmailChangeStep, PendingEmailChange, StoredPassword,
    };
    use pqauth_crypto::password::PasswordHash;

    use super::*;

    fn stored(hash: &str) -> StoredPassword {
        StoredPassword {
            hash: PasswordHash::from_phc(hash),
            pepper_version: None,
            updated_at: at(5),
            reset_required_at: None,
        }
    }

    fn old() -> StoredPassword {
        stored("$argon2id$v=19$m=8,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo")
    }

    fn new() -> StoredPassword {
        stored("$argon2id$v=19$m=8,t=1,p=1$c2FsdHNhbHQ$bmV3aGFzaG5ld2hhc2g")
    }

    /// The batch of a password change. It gives the count of the deleted sessions.
    fn change(
        world: &World,
    ) -> impl Future<Output = Result<Option<usize>, StoreError>> + Send + 'static {
        let (store, user) = (world.store.clone(), world.user);
        async move {
            let changed = store
                .complete_password_change(user, &old().hash, &new(), None)
                .await?;
            Ok(changed.map(|revoked| revoked.len()))
        }
    }

    /// Writes an email change of the user with the link `n`, from the session `session`.
    async fn request(
        store: &PgStore,
        user: UserId,
        n: u8,
        session: Option<SessionId>,
    ) -> Result<(), StoreError> {
        let verify = challenge(n, user, ChallengePurpose::EmailChangeVerify);
        let pending = PendingEmailChange {
            user_id: user,
            email: Email::new("other@example.com"),
            verify: verify.id,
            approve: None,
            session,
        };
        store.create_email_change(&pending, &verify, None).await
    }

    /// A reset claims its link, and a password change ends each reset link. The change comes
    /// first. Thus the reset does not apply, and it changes no row.
    #[test]
    fn crd_5_a_reset_and_a_password_change_do_not_block_each_other() {
        let database = TestDatabase::migrated("crd_5_reset_lock");
        run(async {
            let world = World::new(&database).await;
            world
                .store
                .create_password(world.user, &old())
                .await
                .unwrap();
            world.given(1, ChallengePurpose::SignInPending).await;
            let link = world.given(2, ChallengePurpose::PasswordReset).await;
            let (store, user) = (world.store.clone(), world.user);
            let reset = async move {
                let other = stored("$argon2id$v=19$m=8,t=1,p=1$c2FsdHNhbHQ$cmVzZXRyZXNldHJlc2V0");
                store
                    .complete_password_reset(link.id, user, &other, at(5))
                    .await
            };

            let (changed, reset) = world.race(change(&world), reset).await;
            assert_eq!(changed, Ok(Some(1)));
            assert_eq!(reset, Ok(None));
            let password = world
                .store
                .find_password(world.user)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(password.hash, new().hash);
            let digest = TokenDigest::from_bytes([2; 32]);
            let link = world
                .store
                .find_user_challenge(&digest, ChallengePurpose::PasswordReset)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(link.consumed_at, None);
        });
    }

    /// The answer to an email change claims its link, and a call of `set_email` ends each
    /// link. The call comes first. Thus the answer does not apply, and it changes no row.
    #[test]
    fn crd_6_an_answer_and_a_change_of_the_address_do_not_block_each_other() {
        let database = TestDatabase::migrated("crd_6_answer_lock");
        run(async {
            let world = World::new(&database).await;
            world.given(1, ChallengePurpose::EmailVerification).await;
            request(&world.store, world.user, 2, None).await.unwrap();
            let (store, user) = (world.store.clone(), world.user);
            let link = challenge(2, user, ChallengePurpose::EmailChangeVerify).id;
            let answer = async move { store.answer_email_change(user, link, at(5)).await };

            let (changed, answered) = world.race(world.set_email(), answer).await;
            assert_eq!(changed, Ok(Some(1)));
            assert!(matches!(answered, Ok(EmailChangeStep::NotClaimed)));
            assert_eq!(world.email().await, Some(Email::new("new@example.com")));
            let digest = TokenDigest::from_bytes([2; 32]);
            let (link, _) = world
                .store
                .find_email_change(&digest)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(link.consumed_at, None);
        });
    }

    /// The request of a new verification link locks the user row before it ends the earlier
    /// link (CRD-4).
    #[test]
    fn crd_4_a_new_link_and_a_change_of_the_address_do_not_block_each_other() {
        let database = TestDatabase::migrated("crd_4_link_lock");
        run(async {
            let world = World::new(&database).await;
            world.given(1, ChallengePurpose::PasswordReset).await;
            world.given(2, ChallengePurpose::EmailVerification).await;
            let link = Challenge {
                created_at: at(5),
                ..challenge(3, world.user, ChallengePurpose::EmailVerification)
            };
            let store = world.store.clone();
            let renew = async move {
                let email = Email::new("ada@example.com");
                store.renew_verification_link(&link, &email).await
            };
            let (changed, renewed) = world.race(world.set_email(), renew).await;
            assert_eq!(changed, Ok(Some(1)));
            assert_eq!(renewed, Ok(false));
        });
    }

    /// The request of an email change deletes the earlier pending row, and then the insert of
    /// the link locks the user row. A delete of the session changes the pending row.
    #[test]
    fn crd_6_a_request_and_a_change_of_the_address_do_not_block_each_other() {
        let database = TestDatabase::migrated("crd_6_request_lock");
        run(async {
            let world = World::new(&database).await;
            world.given(1, ChallengePurpose::EmailVerification).await;
            let session = Some(session_id());
            request(&world.store, world.user, 2, session).await.unwrap();
            let (store, user) = (world.store.clone(), world.user);
            let next = async move { request(&store, user, 3, None).await };

            let (changed, requested) = world.race(world.set_email(), next).await;
            assert_eq!(changed, Ok(Some(1)));
            assert_eq!(requested, Ok(()));
            let digest = TokenDigest::from_bytes([3; 32]);
            let found = world.store.find_email_change(&digest).await.unwrap();
            assert!(found.is_some());
        });
    }

    /// The deletion of a user deletes the sessions, and then it marks the challenges. A
    /// password change marks the challenges, and then it deletes the sessions.
    #[test]
    fn sto_19_a_deletion_of_the_user_and_a_password_change_do_not_block_each_other() {
        let database = TestDatabase::migrated("sto_19_delete_lock");
        run(async {
            let world = World::new(&database).await;
            world
                .store
                .create_password(world.user, &old())
                .await
                .unwrap();
            // The change locks the challenge 2, and then it waits for the challenge 1.
            world.given(2, ChallengePurpose::SignInPending).await;
            world.given(1, ChallengePurpose::SignInPending).await;
            let (store, user) = (world.store.clone(), world.user);
            let delete = async move { store.delete_user(user, at(5)).await };

            let (changed, deleted) = world.race(change(&world), delete).await;
            assert_eq!(changed, Ok(Some(1)));
            assert_eq!(deleted, Ok(true));
            assert_eq!(world.store.find_user(world.user).await, Ok(None));
        });
    }

    /// The cleanup deletes the challenge of an expired handoff code, and then its flow row
    /// with a cascade. An answer to an email change also deletes the flow row, with the
    /// session. Thus the answer must mark the challenge before it deletes the session.
    #[cfg(feature = "passwordless")]
    #[test]
    fn crd_6_an_answer_and_a_cleanup_of_the_challenges_do_not_block_each_other() {
        use pqauth_core::maintenance::MaintenanceStore as _;
        use pqauth_passwordless::store::{Handoff, PasswordlessStore as _};

        let database = TestDatabase::migrated("crd_6_cleanup_lock");
        run(async {
            let world = World::new(&database).await;
            world.given(1, ChallengePurpose::PasswordReset).await;
            request(&world.store, world.user, 2, None).await.unwrap();
            let code = Challenge {
                expires_at: at(60),
                ..challenge(3, world.user, ChallengePurpose::Handoff)
            };
            let handoff = Handoff {
                session_id: session_id(),
                code_challenge: [7; 32],
            };
            let written = world.store.replace_handoff(&code, &handoff).await;
            assert_eq!(written, Ok(true));
            let claimed = world.store.claim_challenge(code.id, at(5)).await;
            assert_eq!(claimed, Ok(true));
            let (store, user) = (world.store.clone(), world.user);
            let link = challenge(2, user, ChallengePurpose::EmailChangeVerify).id;
            let answer = async move { store.answer_email_change(user, link, at(100)).await };
            let store = world.store.clone();
            let cleanup = async move { store.delete_expired_challenges(at(100), 10).await };

            let (answered, deleted) = world.race(answer, cleanup).await;
            assert!(
                matches!(answered, Ok(EmailChangeStep::Applied { .. })),
                "{answered:?}"
            );
            assert_eq!(deleted, Ok(1));
        });
    }
}
