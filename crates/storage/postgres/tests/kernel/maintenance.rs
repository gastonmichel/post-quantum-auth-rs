//! The races of the maintenance call on Postgres (STO-9, STO-8, SES-2).
//!
//! A transaction moves the expiry of a row and holds the lock of the row. The delete of
//! the expired rows then reads the old version of the row and waits for the lock. When the
//! transaction commits, the delete must examine the new expiry and keep the row.

use core::net::IpAddr;

use pqauth_core::maintenance::MaintenanceStore as _;
use pqauth_core::session::{
    AuthMethod, MethodRecord, Session, SessionRows, SessionStore as _, Strength,
};
use pqauth_core::store::TokenDigest;
use pqauth_core::user::{User, UserStore as _};
use pqauth_store_postgres::PgStore;
use pqauth_types::{Email, SessionId, Timestamp, UserId};
use sqlx::{PgPool, Postgres, Transaction};
use time::OffsetDateTime;

use crate::support::{TestDatabase, run};

fn at(seconds: i64) -> Timestamp {
    Timestamp::from_unix_micros(1_796_460_191_000_000 + seconds * 1_000_000).unwrap()
}

fn time(at: Timestamp) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(at.unix_micros()) * 1_000).unwrap()
}

/// Commits `transaction` after a different connection waits for a lock that it holds.
async fn commit_when_a_connection_waits(pool: &PgPool, transaction: Transaction<'_, Postgres>) {
    loop {
        let waits: i64 = sqlx::query_scalar(include_str!("../sql/lock_waits.sql"))
            .fetch_one(pool)
            .await
            .unwrap();
        if waits > 0 {
            break;
        }
        tokio::task::yield_now().await;
    }
    transaction.commit().await.unwrap();
}

#[test]
fn sto_9_the_delete_of_expired_counters_keeps_a_counter_that_a_concurrent_write_extended() {
    let database = TestDatabase::migrated("sto_9_counters");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        sqlx::query(include_str!("../sql/counter_insert.sql"))
            .bind("a")
            .bind(time(at(599)))
            .execute(&pool)
            .await
            .unwrap();
        let mut transaction = pool.begin().await.unwrap();
        sqlx::query(include_str!("../sql/counter_extend.sql"))
            .bind("a")
            .bind(time(at(900)))
            .execute(&mut *transaction)
            .await
            .unwrap();

        let cleanup = {
            let store = store.clone();
            tokio::spawn(async move { store.delete_expired_counters(at(600), 5).await })
        };
        commit_when_a_connection_waits(&pool, transaction).await;

        assert_eq!(cleanup.await.unwrap(), Ok(0));
        let key: Option<String> = sqlx::query_scalar(include_str!("../sql/counter_find.sql"))
            .bind("a")
            .fetch_optional(&pool)
            .await
            .unwrap();
        assert_eq!(key.as_deref(), Some("a"));
    });
}

#[test]
fn sto_9_the_delete_of_expired_sessions_keeps_a_session_that_a_concurrent_touch_extended() {
    let database = TestDatabase::migrated("sto_9_sessions");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let user = User {
            id: UserId::new(at(0), [1; 10]).unwrap(),
            email: Some(Email::new(String::from("user1@example.com"))),
            email_verified_at: None,
            name: None,
        };
        store.create_user(&user, at(0)).await.unwrap();
        let session = Session {
            id: SessionId::new(at(0), [1; 10]).unwrap(),
            user_id: user.id,
            created_at: at(0),
            last_seen_at: at(0),
            idle_expires_at: at(600),
            absolute_expires_at: at(3600),
            authenticated_at: at(0),
            assurance: 1,
            fresh_assurance: 1,
            classical: false,
            persistent: true,
            ip: Some(IpAddr::from([127, 0, 0, 1])),
            user_agent: None,
        };
        let rows = SessionRows {
            session: session.clone(),
            token_digest: TokenDigest::from_bytes([1; 32]),
            methods: vec![MethodRecord {
                method: AuthMethod::Password,
                strength: Strength::Symmetric,
                at: at(0),
            }],
        };
        store.create_session(&rows).await.unwrap();
        let mut transaction = pool.begin().await.unwrap();
        sqlx::query(include_str!("../sql/session_extend.sql"))
            .bind(sqlx::types::Uuid::parse_str(&session.id.to_string()).unwrap())
            .bind(time(at(900)))
            .execute(&mut *transaction)
            .await
            .unwrap();

        let cleanup = {
            let store = store.clone();
            tokio::spawn(async move { store.delete_expired_sessions(at(600), 5).await })
        };
        commit_when_a_connection_waits(&pool, transaction).await;

        assert_eq!(cleanup.await.unwrap(), Ok(0));
        let found = store
            .find_session(&TokenDigest::from_bytes([1; 32]), at(600))
            .await
            .unwrap();
        assert!(found.is_some());
    });
}
