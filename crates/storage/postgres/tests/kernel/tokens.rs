//! The races of the signing keys on Postgres, and a crash in the activation batch
//! (TOK-2, CRY-4, STO-3).
//!
//! Each call uses a different connection. A test holds the lock of a row, and thus it selects
//! the point at which a batch stops.

use pqauth_core::keys::SigningKeyState;
use pqauth_core::store::StoreError;
use pqauth_crypto::seal::Sealed;
use pqauth_crypto::sig::VerifyingKey;
use pqauth_store_postgres::PgStore;
use pqauth_testkit::{FakeEntropy, TestPorts};
use pqauth_tokens::store::{PrivateKey, StoredSigningKey, TokenStore as _};
use pqauth_tokens::{Audience, AuthTokens as _, TokensConfig, TokensFeature};
use pqauth_types::Timestamp;
use sqlx::{PgPool, Postgres, Transaction};

use crate::support::{TestDatabase, commit_when_a_connection_waits, run};

const API: &str = "https://api.example.com";

fn at(seconds: i64) -> Timestamp {
    Timestamp::from_unix_micros(1_796_460_191_000_000 + seconds * 1_000_000).unwrap()
}

/// The signing key `n` in the state `state`, with a sealed seed.
fn key(n: u8, state: SigningKeyState) -> StoredSigningKey {
    let mut blob = vec![1, 1, 0, 0, 0, 7];
    blob.extend_from_slice(&[n; 72]);
    StoredSigningKey {
        kid: format!("kid-{n}"),
        public_key: VerifyingKey::from_bytes(&[n; 1952]).unwrap(),
        private_key: PrivateKey::Sealed(Sealed::from_bytes(&blob)),
        state,
        created_at: at(i64::from(n)),
        activate_at: at(i64::from(n)),
        retire_at: None,
        remove_at: None,
    }
}

/// Writes the active key 1 and the published key 2, and gives the two rows.
async fn given_rotation(store: &PgStore) -> Vec<StoredSigningKey> {
    let active = key(1, SigningKeyState::Active);
    let next = key(2, SigningKeyState::Published);
    assert_eq!(store.insert_active_signing_key(&active).await, Ok(true));
    let written = store.insert_published_signing_key(&next, "kid-1").await;
    assert_eq!(written, Ok(true));
    vec![active, next]
}

const LOCK: &str = include_str!("../sql/signing_key_row_lock.sql");
const REVOKE: &str = include_str!("../sql/signing_key_revoke_now.sql");

/// Starts a transaction that holds the lock of the row of the key 2.
async fn lock_the_next_key(pool: &PgPool) -> Transaction<'static, Postgres> {
    let mut transaction = pool.begin().await.unwrap();
    let lock = sqlx::query(LOCK).bind("kid-2");
    lock.execute(&mut *transaction).await.unwrap();
    transaction
}

#[test]
fn tok_2_a_crash_between_the_two_steps_of_an_activation_leaves_the_old_key_active() {
    let database = TestDatabase::migrated("tok_2_crash");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let before = given_rotation(&store).await;
        // The first step stopped the key 1. The second step waits for the row of the key 2.
        let lock = lock_the_next_key(&pool).await;
        let other = store.clone();
        let batch = tokio::task::spawn(async move {
            let now = at(302);
            other.activate_signing_key("kid-2", now, at(9000)).await
        });
        // The server stops the connection of the batch, as in a crash of the instance.
        let mut stopped = 0;
        while stopped == 0 {
            assert!(!batch.is_finished(), "the batch must wait for the lock");
            stopped = sqlx::query_scalar::<_, i64>(include_str!("../sql/stop_waiting.sql"))
                .fetch_one(&pool)
                .await
                .unwrap();
            tokio::task::yield_now().await;
        }
        assert_eq!(batch.await.unwrap(), Err(StoreError::Unavailable));
        lock.rollback().await.unwrap();
        // The key 1 is active and has its seed.
        assert_eq!(store.list_signing_keys().await, Ok(before));
        // A later call completes the rotation.
        let activated = store.activate_signing_key("kid-2", at(303), at(9001)).await;
        assert_eq!(activated, Ok(true));
    });
}

#[test]
fn tok_2_an_activation_that_waits_for_a_revocation_changes_no_key() {
    let database = TestDatabase::migrated("tok_2_revocation");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let before = given_rotation(&store).await;
        let mut revocation = lock_the_next_key(&pool).await;
        let revoke = sqlx::query(REVOKE).bind("kid-2");
        revoke.execute(&mut *revocation).await.unwrap();
        let other = store.clone();
        let batch = tokio::task::spawn(async move {
            let now = at(302);
            other.activate_signing_key("kid-2", now, at(9000)).await
        });
        commit_when_a_connection_waits(&pool, revocation, &batch).await;
        assert_eq!(batch.await.unwrap(), Ok(false));
        // The old key signs, and it has its seed. The revoked key is not in the key set.
        let live = store.list_live_signing_keys().await;
        assert_eq!(live, Ok(vec![before[0].clone()]));
    });
}

#[test]
fn cry_4_the_table_refuses_a_row_that_breaks_a_rule_of_the_states() {
    let database = TestDatabase::migrated("cry_4_rules");
    run(async {
        let store = PgStore::new(database.pool().await);
        let no_private_key = StoredSigningKey {
            private_key: PrivateKey::Erased,
            ..key(1, SigningKeyState::Active)
        };
        let result = store.insert_active_signing_key(&no_private_key).await;
        assert_eq!(result, Err(StoreError::Constraint));
        assert_eq!(store.list_signing_keys().await, Ok(vec![]));
    });
}

/// An instance of the application with its own entropy and its own connections.
async fn instance(database: &TestDatabase, ports: &TestPorts, n: u64) -> pqauth_core::Auth {
    let store = PgStore::new(database.pool().await);
    pqauth_testkit::builder(ports)
        .unwrap()
        .entropy(FakeEntropy::with_seed(n))
        .feature(TokensFeature::new(
            TokensConfig::new([Audience::new(API)]),
            store,
        ))
        .build()
        .unwrap()
}

/// Makes one token on each instance at the same time.
async fn mint_on_each(instances: &[pqauth_core::Auth]) {
    let tasks: Vec<_> = instances
        .iter()
        .cloned()
        .map(|auth| {
            tokio::task::spawn(async move {
                let life = core::time::Duration::from_mins(5);
                let tokens = auth.tokens();
                let token = tokens.mint("svc", API, serde_json::Map::new(), life).await;
                token.map(drop)
            })
        })
        .collect();
    for task in tasks {
        task.await.unwrap().unwrap();
    }
}

#[test]
fn tok_2_many_instances_make_one_key_and_complete_one_rotation() {
    let database = TestDatabase::migrated("tok_2_instances");
    run(async {
        let ports = TestPorts::new();
        let mut instances = Vec::new();
        for n in 1..=6 {
            instances.push(instance(&database, &ports, n).await);
        }
        mint_on_each(&instances).await;
        let first = instances[0].tokens().keys().await.unwrap();
        let states = |keys: &[pqauth_tokens::SigningKeyInfo]| -> Vec<SigningKeyState> {
            keys.iter().map(|key| key.state).collect()
        };
        assert_eq!(states(&first), [SigningKeyState::Active]);

        // Each instance starts a rotation. They give the same published key.
        ports.clock.advance(core::time::Duration::from_secs(1));
        let tasks: Vec<_> = instances
            .iter()
            .cloned()
            .map(|auth| tokio::task::spawn(async move { auth.tokens().rotate_key().await }))
            .collect();
        let mut published = std::collections::BTreeSet::new();
        for task in tasks {
            published.insert(task.await.unwrap().unwrap().kid);
        }
        assert_eq!(published.len(), 1);

        // The cache lifetime ended. Each instance tries to make the new key active.
        ports.clock.advance(core::time::Duration::from_secs(300));
        mint_on_each(&instances).await;
        let keys = instances[0].tokens().keys().await.unwrap();
        assert_eq!(
            states(&keys),
            [SigningKeyState::Retiring, SigningKeyState::Active]
        );
        assert_eq!(keys[0].kid, first[0].kid);
        assert!(published.contains(&keys[1].kid));
    });
}
