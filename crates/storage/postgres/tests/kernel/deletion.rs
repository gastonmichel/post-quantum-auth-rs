//! The races of the soft delete with a session write on Postgres (STO-19, CRD-10).
//!
//! A sign-in reads the user, and then it writes a session and a known device. A delete
//! batch can run between the read and the write. The two must not pass each other: the
//! write gives `StoreError::Deleted`, or the batch deletes the written row.

use core::net::IpAddr;

use pqauth_core::device::{DeviceStore as _, KnownDevice};
use pqauth_core::session::{
    AuthMethod, MethodRecord, Session, SessionRows, SessionStore as _, Strength,
};
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::{User, UserStore as _};
use pqauth_store_postgres::PgStore;
use pqauth_types::{DeviceId, Email, SessionId, Timestamp, UserId};
use sqlx::types::Uuid;
use time::OffsetDateTime;

use crate::support::{TestDatabase, commit_when_a_connection_waits, run};

fn at(seconds: i64) -> Timestamp {
    Timestamp::from_unix_micros(1_796_460_191_000_000 + seconds * 1_000_000).unwrap()
}

fn time(at: Timestamp) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(at.unix_micros()) * 1_000).unwrap()
}

fn uuid(text: &str) -> Uuid {
    Uuid::parse_str(text).unwrap()
}

fn user() -> User {
    User {
        id: UserId::new(at(0), [1; 10]).unwrap(),
        email: Some(Email::new(String::from("user1@example.com"))),
        email_verified_at: None,
        name: None,
    }
}

fn session_rows(user: UserId) -> SessionRows {
    SessionRows {
        session: Session {
            id: SessionId::new(at(0), [1; 10]).unwrap(),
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
            ip: Some(IpAddr::from([127, 0, 0, 1])),
            user_agent: None,
        },
        token_digest: TokenDigest::from_bytes([1; 32]),
        methods: vec![MethodRecord {
            method: AuthMethod::Password,
            strength: Strength::Symmetric,
            at: at(0),
        }],
    }
}

fn device(user: UserId) -> KnownDevice {
    KnownDevice {
        id: DeviceId::new(at(0), [1; 10]).unwrap(),
        user_id: user,
        token_digest: TokenDigest::from_bytes([2; 32]),
        label: None,
        ip: None,
        created_at: at(0),
        last_used_at: at(0),
        expires_at: at(3600),
        skip_second_factor_until: None,
    }
}

/// The delete batch holds the lock of the principal row. The writes wait, then they
/// find the mark and write nothing.
#[test]
fn sto_19_a_session_write_that_waits_for_the_delete_batch_writes_nothing() {
    let database = TestDatabase::migrated("sto_19_wait_write");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let ada = user();
        store.create_user(&ada, at(0)).await.unwrap();
        let mut batch = pool.begin().await.unwrap();
        sqlx::query(include_str!("../sql/user_mark_deleted.sql"))
            .bind(uuid(&ada.id.to_string()))
            .bind(time(at(1)))
            .execute(&mut *batch)
            .await
            .unwrap();

        let write = {
            let store = store.clone();
            tokio::spawn(async move {
                let session = store.create_session(&session_rows(ada.id)).await;
                let device = store.create_device(&device(ada.id)).await;
                (session, device)
            })
        };
        commit_when_a_connection_waits(&pool, batch, &write).await;

        let (session, device) = write.await.unwrap();
        assert_eq!(session, Err(StoreError::Deleted));
        assert_eq!(device, Err(StoreError::Deleted));
        assert_eq!(store.restore_user(ada.id).await, Ok(true));
        assert_eq!(store.list_sessions(ada.id, at(1)).await.unwrap().len(), 0);
        assert!(store.list_devices(ada.id, at(1)).await.unwrap().is_empty());
    });
}

/// A session write holds the lock of the principal row. The delete batch waits, and
/// then it deletes the session that the write committed.
#[test]
fn sto_19_the_delete_batch_that_waits_for_a_session_write_deletes_the_session() {
    let database = TestDatabase::migrated("sto_19_wait_delete");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let ada = user();
        store.create_user(&ada, at(0)).await.unwrap();
        let mut write = pool.begin().await.unwrap();
        sqlx::query(include_str!("../sql/principal_lock.sql"))
            .bind(uuid(&ada.id.to_string()))
            .execute(&mut *write)
            .await
            .unwrap();
        sqlx::query(include_str!("../sql/session_insert.sql"))
            .bind(uuid(&SessionId::new(at(0), [1; 10]).unwrap().to_string()))
            .bind(uuid(&ada.id.to_string()))
            .bind(vec![1_u8; 32])
            .bind(time(at(0)))
            .bind(time(at(600)))
            .execute(&mut *write)
            .await
            .unwrap();

        let batch = {
            let store = store.clone();
            tokio::spawn(async move { store.delete_user(ada.id, at(1)).await })
        };
        commit_when_a_connection_waits(&pool, write, &batch).await;

        assert_eq!(batch.await.unwrap(), Ok(true));
        assert_eq!(store.restore_user(ada.id).await, Ok(true));
        let found = store
            .find_session(&TokenDigest::from_bytes([1; 32]), at(1))
            .await
            .unwrap();
        assert!(found.is_none());
    });
}
