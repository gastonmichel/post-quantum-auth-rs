//! Calls of `ApiKeyStore` at the same time, on a database file with more than one connection
//! (AKY-1, STO-3, STO-19). The module `api_keys` of `crates/tools/worker-tests` has the same tests
//! on D1.

use pqauth_api_keys::store::{ApiKeyStore as _, KeyChanges, StoredApiKey};
use pqauth_core::store::StoreError;
use pqauth_core::user::UserStore as _;
use pqauth_store_sqlite::SqliteStore;
use pqauth_types::{ApiKeyId, PrincipalId};

use crate::races::{CALLS, at, digest, given, race, user_id, winner};

/// The number of the call that does a different operation. It is in the middle. Thus other calls
/// can occur before it and after it.
const MIDDLE: u8 = 4;

/// The maximum count of the reads that wait for a deletion. A deletion that fails is never visible.
/// Without this limit, the test does not end.
const MAX_READS: u32 = 10_000;

fn key_id(n: u8) -> ApiKeyId {
    ApiKeyId::new(at(0), [n; 10]).unwrap()
}

fn owner() -> PrincipalId {
    user_id(1).into()
}

/// The two scopes that only the call `n` writes.
fn scopes(n: u8) -> Vec<String> {
    vec![format!("call{n}:read"), format!("call{n}:update")]
}

/// The key `n` of the user 1, which expires at 1000.
fn key(n: u8) -> StoredApiKey {
    StoredApiKey {
        id: key_id(n),
        owner_id: owner(),
        created_by: Some(user_id(1)),
        name: format!("key {n}"),
        display_prefix: "AbCd-_12".to_owned(),
        scopes: scopes(n),
        rate_limit: None,
        expires_at: Some(at(1000)),
        last_used_at: None,
        created_at: at(i64::from(n)),
    }
}

async fn create(store: &SqliteStore, n: u8, max: u32) -> Result<bool, StoreError> {
    store.create_api_key(&key(n), &digest(n), max).await
}

/// The keys of the user 1. The key `n` is there if the result `n` of `found` is `Ok(true)`.
fn written(found: &[Result<bool, StoreError>]) -> Vec<StoredApiKey> {
    (0..CALLS)
        .filter(|n| found[usize::from(*n)] == Ok(true))
        .map(key)
        .collect()
}

#[test]
fn aky_1_creations_at_the_same_time_stop_at_the_maximum_count() {
    given("creations", |store| async move {
        let found = race(&store, |store, n| async move { create(&store, n, 3).await }).await;
        let mut answers = found.clone();
        answers.sort_by_key(|result| *result == Ok(true));
        let (no, yes) = (Ok(false), Ok(true));
        let expected = [&no, &no, &no, &no, &no, &yes, &yes, &yes];
        assert_eq!(answers.iter().collect::<Vec<_>>(), expected);
        // Each key has its two scopes.
        assert_eq!(store.list_api_keys(owner()).await, Ok(written(&found)));
    });
}

#[test]
fn sto_19_creations_and_the_deletion_of_the_owner_at_the_same_time_give_the_correct_answers() {
    given("owner", |store| async move {
        let mut found = race(&store, |store, n| async move {
            if n == MIDDLE {
                return store.delete_user(user_id(1), at(1)).await;
            }
            let found = create(&store, n, 50).await;
            // After the deletion, each call must refuse the key.
            let mut reads = 0;
            while store.find_key_owner(owner()).await.unwrap().is_some() {
                reads += 1;
                assert!(
                    reads < MAX_READS,
                    "the deletion of the owner is not visible"
                );
                tokio::task::yield_now().await;
            }
            let refused = create(&store, 10 + n, 50).await;
            assert_eq!(refused, Err(StoreError::Deleted));
            found
        })
        .await;
        assert_eq!(found[usize::from(MIDDLE)], Ok(true));
        found[usize::from(MIDDLE)] = Err(StoreError::Deleted);
        let correct = |result: &_| matches!(result, Ok(true) | Err(StoreError::Deleted));
        assert!(found.iter().all(correct), "{found:?}");
        // A key is there only if its call gave `Ok(true)`. The restore shows the keys again.
        assert_eq!(store.list_api_keys(owner()).await, Ok(vec![]));
        assert_eq!(store.restore_user(user_id(1)).await, Ok(true));
        assert_eq!(store.list_api_keys(owner()).await, Ok(written(&found)));
    });
}

#[test]
fn aky_1_one_of_the_changes_that_end_the_key_at_the_same_time_is_written() {
    given("end", |store| async move {
        assert_eq!(create(&store, 50, 50).await, Ok(true));
        // The first change makes the key expired for each other change.
        let found = race(&store, |store, n| async move {
            let changes = KeyChanges {
                name: Some(format!("call {n}")),
                scopes: Some(scopes(n)),
                rate_limit: Some(Some(10 + u32::from(n))),
                expires_at: Some(Some(at(10))),
            };
            store
                .update_api_key(owner(), key_id(50), &changes, at(10))
                .await
        })
        .await;
        let won = winner(&found);
        let expected = StoredApiKey {
            name: format!("call {won}"),
            scopes: scopes(won),
            rate_limit: Some(10 + u32::from(won)),
            expires_at: Some(at(10)),
            ..key(50)
        };
        assert_eq!(store.list_api_keys(owner()).await, Ok(vec![expected]));
    });
}

#[test]
fn aky_1_changes_of_the_scopes_at_the_same_time_leave_the_scopes_of_one_change() {
    given("scopes", |store| async move {
        assert_eq!(create(&store, 50, 50).await, Ok(true));
        let found = race(&store, |store, n| async move {
            let changes = KeyChanges {
                name: Some(format!("call {n}")),
                scopes: Some(scopes(n)),
                ..KeyChanges::default()
            };
            store
                .update_api_key(owner(), key_id(50), &changes, at(10))
                .await
        })
        .await;
        assert!(found.iter().all(|result| *result == Ok(true)), "{found:?}");
        let keys = store.list_api_keys(owner()).await.unwrap();
        // The name shows the last change.
        let last = (0..CALLS).find(|n| keys[0].name == format!("call {n}"));
        assert_eq!(keys[0].scopes, scopes(last.unwrap()));
    });
}

#[test]
fn aky_1_changes_and_a_deletion_of_a_key_at_the_same_time_leave_no_row() {
    given("gone", |store| async move {
        assert_eq!(create(&store, 50, 50).await, Ok(true));
        let found = race(&store, |store, n| async move {
            if n == MIDDLE {
                return store.delete_api_key(owner(), key_id(50)).await;
            }
            let changes = KeyChanges {
                scopes: Some(scopes(n)),
                ..KeyChanges::default()
            };
            let change = || store.update_api_key(owner(), key_id(50), &changes, at(10));
            let found = change().await;
            // After the deletion, each call must refuse the change.
            let found_key = async || store.find_api_key(owner(), key_id(50)).await.unwrap();
            if found != Ok(false) {
                let mut reads = 0;
                while found_key().await.is_some() {
                    reads += 1;
                    assert!(reads < MAX_READS, "the deletion of the key is not visible");
                    tokio::task::yield_now().await;
                }
            }
            assert_eq!(found_key().await, None);
            assert_eq!(change().await, Ok(false));
            found
        })
        .await;
        assert_eq!(found[usize::from(MIDDLE)], Ok(true));
        assert!(found.iter().all(Result::is_ok), "{found:?}");
        assert_eq!(store.list_api_keys(owner()).await, Ok(vec![]));
        // No scope stayed for the identifier.
        assert_eq!(create(&store, 50, 50).await, Ok(true));
        assert_eq!(store.list_api_keys(owner()).await, Ok(vec![key(50)]));
    });
}

#[test]
fn aky_1_one_of_the_deletions_at_the_same_time_deletes_the_key() {
    given("key-deletions", |store| async move {
        assert_eq!(create(&store, 50, 50).await, Ok(true));
        let found = race(&store, |store, _| async move {
            store.delete_api_key(owner(), key_id(50)).await
        })
        .await;
        winner(&found);
        assert_eq!(store.list_api_keys(owner()).await, Ok(vec![]));
    });
}

#[test]
fn aky_1_one_of_the_uses_at_the_same_time_writes_the_last_use() {
    given("uses", |store| async move {
        assert_eq!(create(&store, 50, 50).await, Ok(true));
        let found = race(&store, |store, n| async move {
            let now = at(100 + i64::from(n));
            store.touch_api_key(key_id(50), now, at(40)).await
        })
        .await;
        let used = StoredApiKey {
            last_used_at: Some(at(100 + i64::from(winner(&found)))),
            ..key(50)
        };
        assert_eq!(store.list_api_keys(owner()).await, Ok(vec![used]));
    });
}

#[test]
fn arc_6_one_of_the_claims_of_a_notice_at_the_same_time_wins() {
    given("notices", |store| async move {
        assert_eq!(create(&store, 50, 50).await, Ok(true));
        let found = race(&store, |store, _| async move {
            store
                .claim_expiry_notice(key_id(50), at(1000), at(900))
                .await
        })
        .await;
        winner(&found);
    });
}

#[test]
fn sto_9_the_cleanups_at_the_same_time_count_each_expired_key_one_time() {
    given("expired", |store| async move {
        for n in 0..8 {
            assert_eq!(create(&store, n, 50).await, Ok(true));
        }
        let mut found = race(&store, |store, _| async move {
            store.delete_expired_api_keys(at(1000), 3).await.unwrap()
        })
        .await;
        found.sort_unstable();
        // The count has no scope that the cascade deleted.
        assert_eq!(found, [0, 0, 0, 0, 0, 2, 3, 3]);
    });
}
