//! The races of the exchange of a handoff code with a revocation on Postgres (PWL-7, SES-6,
//! STO-3).
//!
//! An exchange writes a session that the revocation did not see. The two must not pass each
//! other: the exchange writes nothing, or the revocation also deletes the new session.

use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::session::{
    AuthMethod, MethodRecord, Session, SessionRows, SessionStore as _, Strength,
};
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::{User, UserStore as _};
use pqauth_passwordless::store::{Handoff, PasswordlessStore as _};
use pqauth_store_postgres::PgStore;
use pqauth_types::{ChallengeId, SessionId, Timestamp, UserId};
use sqlx::types::Uuid;
use sqlx::{PgPool, Postgres, Transaction};
use tokio::task::JoinHandle;

use crate::support::{TestDatabase, commit_when_connections_wait, run};

fn at(seconds: i64) -> Timestamp {
    Timestamp::from_unix_micros(1_796_460_191_000_000 + seconds * 1_000_000).unwrap()
}

fn session_rows(n: u8, user: UserId, method: AuthMethod) -> SessionRows {
    SessionRows {
        session: Session {
            id: SessionId::new(at(0), [n; 10]).unwrap(),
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
        token_digest: TokenDigest::from_bytes([n; 32]),
        methods: vec![MethodRecord {
            method,
            strength: Strength::Symmetric,
            at: at(0),
        }],
    }
}

/// The user, the source session 1 and the open code of the session.
struct World {
    pool: PgPool,
    store: PgStore,
    user: UserId,
    source: SessionId,
    code: ChallengeId,
}

impl World {
    async fn new(database: &TestDatabase) -> Self {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let user = UserId::new(at(0), [1; 10]).unwrap();
        let ada = User {
            id: user,
            email: None,
            email_verified_at: None,
            name: None,
        };
        store.create_user(&ada, at(0)).await.unwrap();
        let source = session_rows(1, user, AuthMethod::Password);
        store.create_session(&source).await.unwrap();
        let challenge = Challenge {
            id: ChallengeId::new(at(0), [1; 10]).unwrap(),
            purpose: ChallengePurpose::Handoff,
            user_id: Some(user),
            secret_digest: Some(TokenDigest::from_bytes([9; 32])),
            attempts: 0,
            max_attempts: 1,
            created_at: at(0),
            expires_at: at(60),
            consumed_at: None,
            denied_after_sign_in: None,
        };
        let handoff = Handoff {
            session_id: source.session.id,
            code_challenge: [7; 32],
        };
        assert_eq!(store.replace_handoff(&challenge, &handoff).await, Ok(true));
        Self {
            pool,
            store,
            user,
            source: source.session.id,
            code: challenge.id,
        }
    }

    /// Starts a transaction that runs the fixture `sql` with the identifier `id`.
    async fn hold(&self, sql: &'static str, id: String) -> Transaction<'static, Postgres> {
        let mut transaction = self.pool.begin().await.unwrap();
        sqlx::query(sql)
            .bind(Uuid::parse_str(&id).unwrap())
            .execute(&mut *transaction)
            .await
            .unwrap();
        transaction
    }

    /// Starts the exchange of the code. The task gives the count of written sessions.
    fn exchange(&self) -> JoinHandle<Result<usize, StoreError>> {
        let (store, code, source) = (self.store.clone(), self.code, self.source);
        let rows = session_rows(2, self.user, AuthMethod::Handoff);
        tokio::spawn(async move {
            let written = store.exchange_handoff(code, source, &rows, at(5)).await?;
            Ok(usize::from(written))
        })
    }

    /// Waits until `count` connections wait for a lock, or until `task` ends.
    async fn wait_for_locks<T>(&self, count: i64, task: &JoinHandle<T>) {
        while !task.is_finished() {
            let waits: i64 = sqlx::query_scalar(include_str!("../sql/lock_waits.sql"))
                .fetch_one(&self.pool)
                .await
                .unwrap();
            if waits >= count {
                break;
            }
            tokio::task::yield_now().await;
        }
    }

    async fn sessions(&self) -> usize {
        let sessions = self.store.list_sessions(self.user, at(5)).await.unwrap();
        sessions.len()
    }
}

/// The exchange holds its locks and waits for the claim. A revocation of each session then
/// waits for the exchange, and it also deletes the new session.
#[test]
fn pwl_7_a_revocation_of_each_session_that_waits_for_an_exchange_deletes_the_new_session() {
    let database = TestDatabase::migrated("pwl_7_revoke_all");
    run(async {
        let world = World::new(&database).await;
        let sql = include_str!("../sql/challenge_row_lock.sql");
        let held = world.hold(sql, world.code.to_string()).await;
        let exchange = world.exchange();
        world.wait_for_locks(1, &exchange).await;
        let revocation = {
            let (store, user) = (world.store.clone(), world.user);
            tokio::spawn(async move { Ok(store.delete_sessions(user, None).await?.len()) })
        };
        let tasks = [exchange, revocation];
        commit_when_connections_wait(&world.pool, held, 2, &tasks).await;

        let [exchange, revocation] = tasks;
        assert_eq!(exchange.await.unwrap(), Ok(1));
        assert_eq!(revocation.await.unwrap(), Ok(2));
        assert_eq!(world.sessions().await, 0);
    });
}

/// A revocation of the source session holds the session row. The exchange waits, and then
/// it writes nothing.
#[test]
fn pwl_7_an_exchange_that_waits_for_a_revocation_of_the_source_writes_nothing() {
    let database = TestDatabase::migrated("pwl_7_revoke_source");
    run(async {
        let world = World::new(&database).await;
        let sql = include_str!("../sql/session_delete.sql");
        let held = world.hold(sql, world.source.to_string()).await;
        let tasks = [world.exchange()];
        commit_when_connections_wait(&world.pool, held, 1, &tasks).await;

        let [exchange] = tasks;
        assert_eq!(exchange.await.unwrap(), Ok(0));
        assert_eq!(world.sessions().await, 0);
    });
}

/// A password change closes the code and deletes the sessions. The exchange locks the
/// session and then the code. Thus the change must wait for the exchange before it locks the
/// code. Else the two batches wait for each other, and the database aborts one of them.
#[cfg(feature = "credentials")]
#[test]
fn pwl_7_a_password_change_and_an_exchange_at_the_same_time_do_not_block_each_other() {
    use pqauth_credentials::store::{CredentialStore as _, StoredPassword};
    use pqauth_crypto::password::PasswordHash;

    let stored = |hash: &str| StoredPassword {
        hash: PasswordHash::from_phc(hash),
        pepper_version: None,
        updated_at: at(5),
        reset_required_at: None,
    };
    let old = stored("$argon2id$v=19$m=8,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo");
    let new = stored("$argon2id$v=19$m=8,t=1,p=1$c2FsdHNhbHQ$bmV3aGFzaG5ld2hhc2g");
    let reset = ChallengeId::new(at(0), [3; 10]).unwrap();

    for (name, first, with_reset) in [
        ("pwl_7_change", false, false),
        ("pwl_7_first_password", true, false),
        ("pwl_7_reset", false, true),
    ] {
        let database = TestDatabase::migrated(name);
        run(async {
            let world = World::new(&database).await;
            if !first {
                world.store.create_password(world.user, &old).await.unwrap();
            }
            if with_reset {
                use pqauth_core::challenge::ChallengeStore as _;
                let link = Challenge {
                    id: reset,
                    purpose: ChallengePurpose::PasswordReset,
                    user_id: Some(world.user),
                    secret_digest: Some(TokenDigest::from_bytes([8; 32])),
                    attempts: 0,
                    max_attempts: 5,
                    created_at: at(0),
                    expires_at: at(600),
                    consumed_at: None,
                    denied_after_sign_in: None,
                };
                world.store.create_challenge(&link).await.unwrap();
            }
            let sql = include_str!("../sql/session_row_lock.sql");
            let held = world.hold(sql, world.source.to_string()).await;
            let exchange = world.exchange();
            world.wait_for_locks(1, &exchange).await;
            let change = {
                let (store, user) = (world.store.clone(), world.user);
                let (old, new) = (old.clone(), new.clone());
                tokio::spawn(async move {
                    let revoked = if first {
                        Some(store.complete_first_password(user, &new, None).await?)
                    } else if with_reset {
                        store
                            .complete_password_reset(reset, user, &new, at(5))
                            .await?
                            .map(|reset| reset.revoked)
                    } else {
                        store
                            .complete_password_change(user, &old.hash, &new, None)
                            .await?
                    };
                    Ok(revoked.unwrap().len())
                })
            };
            let tasks = [exchange, change];
            commit_when_connections_wait(&world.pool, held, 2, &tasks).await;

            let [exchange, change] = tasks;
            assert_eq!(exchange.await.unwrap(), Ok(1), "{name}");
            assert_eq!(change.await.unwrap(), Ok(2), "{name}");
            assert_eq!(world.sessions().await, 0, "{name}");
        });
    }
}
