//! The races of the admin feature on Postgres (ADM-1, ADM-2, SES-11, STO-3).
//!
//! Each call uses a different connection. A test holds a lock until the batches wait. Thus the
//! batches always run at the same time.

use pqauth_admin::store::{
    AdminStore as _, Authority, NewAccount, StoredBan, Target, UserUpdate, Written,
};
use pqauth_core::session::{
    AuthMethod, MethodRecord, Session, SessionRows, SessionStore as _, Strength,
};
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::{User, UserStore as _};
use pqauth_store_postgres::PgStore;
use pqauth_types::{Email, SessionId, Timestamp, UserId};
use sqlx::types::Uuid;
use sqlx::types::time::OffsetDateTime;
use sqlx::{PgPool, Postgres, Transaction};

use crate::support::{
    TestDatabase, commit_when_a_connection_waits, commit_when_connections_wait, run,
};

const LOCK_PRINCIPALS: &str = include_str!("../../sql/admin/principals_lock.sql");
const DELETE_ROLES: &str = include_str!("../../sql/admin/global_roles_delete.sql");
const SET_BAN: &str = include_str!("../../sql/admin/ban_set.sql");
const SET_EMAIL: &str = include_str!("../../sql/kernel/user_email_set.sql");
const CREATE_SESSION: &str = include_str!("../../sql/kernel/session_create.sql");

fn at(seconds: i64) -> Timestamp {
    Timestamp::from_unix_micros(1_796_460_191_000_000 + seconds * 1_000_000).unwrap()
}

fn time(at: Timestamp) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(at.unix_micros()) * 1_000).unwrap()
}

fn uuid(id: impl core::fmt::Display) -> Uuid {
    id.to_string().parse().unwrap()
}

fn session_id() -> SessionId {
    SessionId::new(at(0), [1; 10]).unwrap()
}

fn admin() -> Vec<String> {
    vec![String::from("admin")]
}

fn ban(by: Option<UserId>) -> StoredBan {
    StoredBan {
        reason: String::from("spam"),
        banned_by: by,
        created_at: at(5),
        expires_at: None,
    }
}

fn system(user: UserId, roles: &[String]) -> Target<'_> {
    Target {
        user,
        roles,
        authority: None,
        seen: None,
    }
}

async fn given_user(store: &PgStore, n: u8) -> UserId {
    let user = User {
        id: UserId::new(at(0), [n; 10]).unwrap(),
        email: None,
        email_verified_at: None,
        name: None,
    };
    store.create_user(&user, at(0)).await.unwrap();
    user.id
}

async fn given_admin(store: &PgStore, n: u8) -> UserId {
    let user = given_user(store, n).await;
    let roles = admin();
    let written = store.set_global_roles(system(user, &[]), &roles, at(0));
    assert_eq!(written.await, Ok(Written::Done(())));
    user
}

/// Starts a transaction that holds the principals of `users`.
async fn hold(pool: &PgPool, users: &[UserId]) -> Transaction<'static, Postgres> {
    let mut transaction = pool.begin().await.unwrap();
    let users: Vec<Uuid> = users.iter().map(uuid).collect();
    let lock = sqlx::query(LOCK_PRINCIPALS).bind(users);
    lock.execute(&mut *transaction).await.unwrap();
    transaction
}

#[test]
fn adm_1_a_change_that_waits_for_the_loss_of_the_role_of_the_administrator_writes_nothing() {
    let database = TestDatabase::migrated("adm_1_stale");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let (ada, bob) = (given_admin(&store, 1).await, given_user(&store, 2).await);
        // A batch took the role of ada, and it did not commit.
        let mut first = hold(&pool, &[ada]).await;
        let delete = sqlx::query(DELETE_ROLES).bind(uuid(ada));
        delete.execute(&mut *first).await.unwrap();
        let other = store.clone();
        let batch = tokio::task::spawn(async move {
            let roles = admin();
            let target = Target {
                user: bob,
                roles: &[],
                authority: Some(Authority {
                    caller: ada,
                    roles: &roles,
                }),
                seen: None,
            };
            other.set_global_roles(target, &roles, at(5)).await
        });
        commit_when_a_connection_waits(&pool, first, &batch).await;
        assert_eq!(batch.await.unwrap(), Ok(Written::Stale));
        assert_eq!(store.find_global_roles(bob).await, Ok(vec![]));
    });
}

#[test]
fn adm_4_a_creation_that_waits_for_the_loss_of_the_role_of_the_administrator_writes_nothing() {
    let database = TestDatabase::migrated("adm_4_creation");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let ada = given_admin(&store, 1).await;
        // A batch took the role of ada, and it did not commit.
        let mut first = hold(&pool, &[ada]).await;
        let delete = sqlx::query(DELETE_ROLES).bind(uuid(ada));
        delete.execute(&mut *first).await.unwrap();
        let other = store.clone();
        let batch = tokio::task::spawn(async move {
            let roles = admin();
            let user = User {
                id: UserId::new(at(0), [2; 10]).unwrap(),
                email: None,
                email_verified_at: None,
                name: None,
            };
            let new = NewAccount {
                user: &user,
                roles: &roles,
                link: None,
                authority: Some(Authority {
                    caller: ada,
                    roles: &roles,
                }),
            };
            other.create_account(new, at(5)).await
        });
        commit_when_a_connection_waits(&pool, first, &batch).await;
        assert_eq!(batch.await.unwrap(), Ok(Written::Stale));
        let user = UserId::new(at(0), [2; 10]).unwrap();
        assert_eq!(store.find_user(user).await, Ok(None));
    });
}

#[test]
fn adm_4_a_role_change_that_waits_for_a_change_of_the_address_writes_nothing() {
    let database = TestDatabase::migrated("adm_4_address");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let ada = given_user(&store, 1).await;
        let old = store.find_user(ada).await.unwrap().unwrap();
        // The change of an address does not lock the principal. It did not commit.
        let mut first = pool.begin().await.unwrap();
        let write = sqlx::query(SET_EMAIL)
            .bind("new@example.com")
            .bind("new@example.com")
            .bind(time(at(1)))
            .bind(uuid(ada));
        write.execute(&mut *first).await.unwrap();
        let other = store.clone();
        let batch = tokio::task::spawn(async move {
            let target = Target {
                seen: Some(&old),
                ..system(ada, &[])
            };
            other.set_global_roles(target, &admin(), at(5)).await
        });
        commit_when_a_connection_waits(&pool, first, &batch).await;
        assert_eq!(batch.await.unwrap(), Ok(Written::Stale));
        assert_eq!(store.find_global_roles(ada).await, Ok(vec![]));
    });
}

#[test]
fn adm_1_two_administrators_who_take_the_role_of_each_other_write_one_time() {
    let database = TestDatabase::migrated("adm_1_each_other");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let (ada, bob) = (given_admin(&store, 1).await, given_admin(&store, 2).await);
        let lock = hold(&pool, &[ada, bob]).await;
        let tasks = [(ada, bob), (bob, ada)].map(|(caller, user)| {
            let store = store.clone();
            tokio::task::spawn(async move {
                let roles = admin();
                let target = Target {
                    user,
                    roles: &roles,
                    authority: Some(Authority {
                        caller,
                        roles: &roles,
                    }),
                    seen: None,
                };
                store.set_global_roles(target, &[], at(5)).await.unwrap()
            })
        });
        commit_when_connections_wait(&pool, lock, 2, &tasks).await;
        let mut done = 0;
        for task in tasks {
            done += usize::from(task.await.unwrap() == Written::Done(()));
        }
        assert_eq!(done, 1);
        let left = store.find_global_roles(ada).await.unwrap().len()
            + store.find_global_roles(bob).await.unwrap().len();
        assert_eq!(left, 1);
    });
}

#[test]
fn adm_2_two_administrators_who_ban_each_other_write_one_time() {
    let database = TestDatabase::migrated("adm_2_each_other");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let (ada, bob) = (given_admin(&store, 1).await, given_admin(&store, 2).await);
        let lock = hold(&pool, &[ada, bob]).await;
        let tasks = [(ada, bob), (bob, ada)].map(|(caller, user)| {
            let store = store.clone();
            tokio::task::spawn(async move {
                let roles = admin();
                let target = Target {
                    user,
                    roles: &roles,
                    authority: Some(Authority {
                        caller,
                        roles: &roles,
                    }),
                    seen: None,
                };
                store.ban_user(target, &ban(Some(caller))).await.unwrap()
            })
        });
        commit_when_connections_wait(&pool, lock, 2, &tasks).await;
        let mut done = 0;
        for task in tasks {
            done += usize::from(task.await.unwrap() == Written::Done(vec![]));
        }
        assert_eq!(done, 1);
    });
}

#[test]
fn adm_2_a_ban_waits_for_the_write_of_a_session_and_then_deletes_it() {
    let database = TestDatabase::migrated("adm_2_ban_waits");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let ada = given_user(&store, 1).await;
        // A sign-in wrote its session, and it did not commit.
        let mut sign_in = pool.begin().await.unwrap();
        let none: Option<&str> = None;
        let write = sqlx::query(CREATE_SESSION)
            .bind(uuid(session_id()))
            .bind(uuid(ada))
            .bind(vec![1_u8; 32])
            .bind(time(at(0)))
            .bind(time(at(0)))
            .bind(time(at(100)))
            .bind(time(at(100)))
            .bind(time(at(0)))
            .bind(1_i16)
            .bind(1_i16)
            .bind(false)
            .bind(true)
            .bind(none)
            .bind(none)
            .bind(vec!["password"])
            .bind(vec!["symmetric"])
            .bind(vec![time(at(0))]);
        write.execute(&mut *sign_in).await.unwrap();
        let other = store.clone();
        let batch = tokio::task::spawn(async move {
            other.ban_user(system(ada, &[]), &ban(None)).await.unwrap()
        });
        commit_when_a_connection_waits(&pool, sign_in, &batch).await;
        assert_eq!(batch.await.unwrap(), Written::Done(vec![session_id()]));
        let left = store.find_session_by_id(session_id(), at(5)).await.unwrap();
        assert!(left.is_none());
    });
}

#[test]
fn adm_2_the_write_of_a_session_waits_for_a_ban_and_then_the_ban_is_visible() {
    let database = TestDatabase::migrated("adm_2_session_waits");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let ada = given_user(&store, 1).await;
        // A ban did its writes, and it did not commit.
        let mut first = hold(&pool, &[ada]).await;
        let write = sqlx::query(SET_BAN)
            .bind(uuid(ada))
            .bind("spam")
            .bind(None::<Uuid>)
            .bind(time(at(5)))
            .bind(None::<OffsetDateTime>);
        write.execute(&mut *first).await.unwrap();
        let other = store.clone();
        let sign_in = tokio::task::spawn(async move {
            let rows = SessionRows {
                session: Session {
                    id: session_id(),
                    user_id: ada,
                    created_at: at(0),
                    last_seen_at: at(0),
                    idle_expires_at: at(100),
                    absolute_expires_at: at(100),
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
            other.create_session(&rows).await.unwrap();
            // The kernel makes this read after each write of a session (ADM-2).
            other.find_ban(ada, at(5)).await.unwrap()
        });
        commit_when_a_connection_waits(&pool, first, &sign_in).await;
        assert_eq!(sign_in.await.unwrap(), Some(ban(None)));
    });
}

/// STO-3: Postgres reads the rows before its commit. Thus a corrupt session row drops the
/// transaction, and the caller gets an error that starts no step.
#[test]
fn sto_3_a_corrupt_session_row_drops_the_transaction_of_a_ban_and_of_a_change_of_the_address() {
    let database = TestDatabase::migrated("sto_3_corrupt");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let ada = given_user(&store, 1).await;
        // A UUID of the version 4. pqauth writes only the version 7.
        let corrupt: Uuid = "0193a5e2-7c3b-4d4e-8f1a-2b3c4d5e6f70".parse().unwrap();
        let sessions = [(1_u8, uuid(session_id())), (2, corrupt)];
        for (n, id) in sessions {
            sqlx::query(include_str!("../sql/session_insert.sql"))
                .bind(id)
                .bind(uuid(ada))
                .bind(vec![n; 32])
                .bind(time(at(0)))
                .bind(time(at(600)))
                .execute(&pool)
                .await
                .unwrap();
        }
        let ban = ban(None);
        let invalid = Some(StoreError::InvalidRow);
        let banned = store.ban_user_committed(system(ada, &[]), &ban).await;
        assert_eq!(banned.err(), invalid);
        let email = Email::new("new@example.com");
        let changed = store.set_user_email_committed(ada, &email, at(5)).await;
        assert_eq!(changed.err(), invalid);
        let update = UserUpdate {
            name: None,
            email: Some(&email),
        };
        let changed = store.update_user_committed(system(ada, &[]), update, at(5));
        assert_eq!(changed.await.err(), invalid);
        let deleted = store.delete_sessions_committed(ada, None).await;
        assert_eq!(deleted.err(), invalid);

        assert_eq!(store.find_ban(ada, at(5)).await, Ok(None));
        let found = store.find_user(ada).await.unwrap().unwrap();
        assert_eq!(found.email, None);
        // The two sessions stay. The deletion of the user reads no identifier, and it is a success.
        let left: i64 = sqlx::query_scalar(include_str!("../sql/sessions_count.sql"))
            .bind(uuid(ada))
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(left, 2);
        assert_eq!(store.delete_user(ada, at(6)).await, Ok(true));
    });
}
