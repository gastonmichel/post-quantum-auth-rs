//! Calls of `TokenStore` at the same time, on a database file with more than one connection
//! (CRY-3, CRY-4, TOK-2, STO-3). The module `tokens` of `crates/tools/worker-tests` has the same
//! tests on D1.

use pqauth_core::keys::SigningKeyState;
use pqauth_crypto::seal::Sealed;
use pqauth_crypto::sig::VerifyingKey;
use pqauth_store_sqlite::SqliteStore;
use pqauth_tokens::store::{PrivateKey, StoredSigningKey, TokenStore as _};

use crate::races::{at, given, race, winner};

/// The number of the call that does a different operation. It is in the middle. Thus other calls
/// can occur before it and after it.
const MIDDLE: u8 = 4;

fn kid(n: u8) -> String {
    format!("kid-{n}")
}

/// A sealed seed under the key version `version`, with the bytes `n`.
fn sealed(version: u8, n: u8) -> PrivateKey {
    let mut blob = vec![1, 1, 0, 0, 0, version];
    blob.extend_from_slice(&[n; 72]);
    PrivateKey::Sealed(Sealed::from_bytes(&blob))
}

/// The active key `n` with a seed under the key version 7.
fn active(n: u8) -> StoredSigningKey {
    StoredSigningKey {
        kid: kid(n),
        public_key: VerifyingKey::from_bytes(&[n; 1952]).unwrap(),
        private_key: sealed(7, n),
        state: SigningKeyState::Active,
        created_at: at(i64::from(n)),
        activate_at: at(i64::from(n)),
        retire_at: None,
        remove_at: None,
    }
}

fn published(n: u8) -> StoredSigningKey {
    StoredSigningKey {
        state: SigningKeyState::Published,
        ..active(n)
    }
}

/// The key `n` after its stop at `retire_at`. The store erased its seed.
fn stopped(n: u8, state: SigningKeyState, retire_at: i64, remove_at: i64) -> StoredSigningKey {
    StoredSigningKey {
        private_key: PrivateKey::Erased,
        state,
        retire_at: Some(at(retire_at)),
        remove_at: Some(at(remove_at)),
        ..active(n)
    }
}

/// Writes the active key 1 and the published key 2.
async fn given_rotation(store: &SqliteStore) {
    assert_eq!(store.insert_active_signing_key(&active(1)).await, Ok(true));
    let next = published(2);
    let written = store.insert_published_signing_key(&next, "kid-1").await;
    assert_eq!(written, Ok(true));
}

#[test]
fn cry_4_one_of_the_first_keys_at_the_same_time_is_written() {
    given("first-keys", |store| async move {
        let found = race(&store, |store, number| async move {
            store.insert_active_signing_key(&active(10 + number)).await
        })
        .await;
        let expected = active(10 + winner(&found));
        assert_eq!(store.list_signing_keys().await, Ok(vec![expected]));
    });
}

#[test]
fn tok_2_one_of_the_servers_that_rotate_at_the_same_time_makes_the_next_key() {
    given("servers", |store| async move {
        let first = store.insert_active_signing_key(&active(1)).await;
        assert_eq!(first, Ok(true));
        // Each server read the active key 1. It publishes its own key and then starts it.
        let found = race(&store, |store, number| async move {
            let next = published(10 + number);
            let written = store.insert_published_signing_key(&next, "kid-1").await;
            let started = store.activate_signing_key(&next.kid, at(50), at(60)).await;
            assert_eq!(written, started);
            written
        })
        .await;
        let new = StoredSigningKey {
            activate_at: at(50),
            ..active(10 + winner(&found))
        };
        let old = stopped(1, SigningKeyState::Retiring, 50, 60);
        assert_eq!(store.list_signing_keys().await, Ok(vec![old, new]));
    });
}

#[test]
fn tok_2_one_of_the_activations_at_the_same_time_writes_its_times() {
    given("activations", |store| async move {
        given_rotation(&store).await;
        let found = race(&store, |store, number| async move {
            let (now, remove_at) = (50 + i64::from(number), 90 + i64::from(number));
            store
                .activate_signing_key("kid-2", at(now), at(remove_at))
                .await
        })
        .await;
        let won = i64::from(winner(&found));
        let new = StoredSigningKey {
            activate_at: at(50 + won),
            ..active(2)
        };
        let old = stopped(1, SigningKeyState::Retiring, 50 + won, 90 + won);
        assert_eq!(store.list_signing_keys().await, Ok(vec![old, new]));
    });
}

#[test]
fn tok_2_activations_and_a_revocation_at_the_same_time_give_the_correct_answers() {
    given("revocation", |store| async move {
        given_rotation(&store).await;
        let mut found = race(&store, |store, number| async move {
            let now = at(50 + i64::from(number));
            if number == MIDDLE {
                store.revoke_signing_key("kid-2", now).await
            } else {
                store.activate_signing_key("kid-2", now, at(90)).await
            }
        })
        .await;
        // The revocation has the same answer before and after an activation.
        assert_eq!(found[usize::from(MIDDLE)], Ok(true));
        found[usize::from(MIDDLE)] = Ok(false);
        let keys = store.list_signing_keys().await.unwrap();
        let revoked = stopped(2, SigningKeyState::Retired, 54, 54);
        if found.contains(&Ok(true)) {
            let started = 50 + i64::from(winner(&found));
            let old = stopped(1, SigningKeyState::Retiring, started, 90);
            let new = StoredSigningKey {
                activate_at: at(started),
                ..revoked
            };
            assert_eq!(keys, [old, new]);
        } else {
            // The revocation was first. No activation stopped the active key.
            assert!(found.iter().all(|result| *result == Ok(false)), "{found:?}");
            assert_eq!(keys, [active(1), revoked]);
        }
    });
}

#[test]
fn tok_2_one_of_the_revocations_at_the_same_time_writes_its_time() {
    given("revocations", |store| async move {
        given_rotation(&store).await;
        let found = race(&store, |store, number| async move {
            let now = at(50 + i64::from(number));
            store.revoke_signing_key("kid-1", now).await
        })
        .await;
        let time = 50 + i64::from(winner(&found));
        let revoked = stopped(1, SigningKeyState::Retired, time, time);
        let keys = store.list_signing_keys().await;
        assert_eq!(keys, Ok(vec![revoked, published(2)]));
    });
}

#[test]
fn cry_3_one_of_the_new_seals_at_the_same_time_is_written() {
    given("seals", |store| async move {
        given_rotation(&store).await;
        let found = race(&store, |store, number| async move {
            let PrivateKey::Sealed(seed) = sealed(8, 100 + number) else {
                panic!("the seed is sealed");
            };
            store.reseal_signing_key("kid-1", 7, &seed).await
        })
        .await;
        let resealed = StoredSigningKey {
            private_key: sealed(8, 100 + winner(&found)),
            ..active(1)
        };
        let keys = store.list_signing_keys().await;
        assert_eq!(keys, Ok(vec![resealed, published(2)]));
    });
}

#[test]
fn cry_4_one_of_the_cleanups_at_the_same_time_counts_the_key() {
    given("cleanups", |store| async move {
        given_rotation(&store).await;
        let started = store.activate_signing_key("kid-2", at(50), at(90)).await;
        assert_eq!(started, Ok(true));
        let mut found = race(&store, |store, _| async move {
            store.retire_signing_keys(at(90)).await.unwrap()
        })
        .await;
        found.sort_unstable();
        assert_eq!(found, [0, 0, 0, 0, 0, 0, 0, 1]);
    });
}
