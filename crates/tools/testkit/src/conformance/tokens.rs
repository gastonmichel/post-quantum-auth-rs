//! The cases of `TokenStore`: the signing keys (CRY-4, TOK-2).

use pqauth_core::keys::SigningKeyState;
use pqauth_crypto::seal::Sealed;
use pqauth_crypto::sig::VerifyingKey;
use pqauth_tokens::store::{PrivateKey, StoredSigningKey, TokenStore};

use super::ConformanceStore;
use super::fixtures::at;
use super::join::join_all;

/// The name of each case that uses the tokens feature (TOK-2, STO-2).
pub const TOKENS_CASES: &[&str] = &[
    "cry_4_insert_active_signing_key_then_list_gives_the_same_row",
    "cry_13_an_external_key_reads_back_with_no_seed",
    "cry_4_only_one_key_can_be_active",
    "tok_2_insert_published_signing_key_needs_the_expected_active_key",
    "tok_2_activate_signing_key_changes_the_two_keys_in_one_batch",
    "tok_2_activate_signing_key_with_no_active_key_makes_the_published_key_active",
    "tok_2_revoke_signing_key_retires_a_key_in_each_state_one_time",
    "cry_4_retire_signing_keys_retires_only_the_keys_past_their_time",
    "cry_3_reseal_signing_key_needs_the_expected_key_version",
    "cry_3_count_signing_keys_with_key_version_counts_the_seeds_of_the_version",
    "tok_2_concurrent_first_keys_leave_one_active_key",
    "tok_2_concurrent_rotations_leave_one_published_key",
    "tok_2_concurrent_activations_give_one_success",
    "tok_2_an_activation_and_a_revocation_at_the_same_time_leave_no_revoked_key",
];

/// A sealed blob under the key version `version`, with the bytes `n`.
fn sealed(version: u8, n: u8) -> Sealed {
    let mut blob = vec![1, 1, 0, 0, 0, version];
    blob.extend_from_slice(&[n; 72]);
    Sealed::from_bytes(&blob)
}

/// The active key `n`, created at `at(n)`, with a sealed seed of the key version 7.
fn key(n: u8) -> StoredSigningKey {
    let created = at(i64::from(n));
    StoredSigningKey {
        kid: format!("kid-{n}"),
        public_key: VerifyingKey::from_bytes(&[n; 1952]).unwrap(),
        private_key: PrivateKey::Sealed(sealed(7, n)),
        state: SigningKeyState::Active,
        created_at: created,
        activate_at: created,
        retire_at: None,
        remove_at: None,
    }
}

/// The published key `n`, which starts to sign 300 seconds after its creation.
fn published(n: u8) -> StoredSigningKey {
    StoredSigningKey {
        state: SigningKeyState::Published,
        activate_at: at(i64::from(n) + 300),
        ..key(n)
    }
}

/// Writes the active key 1 and the published key 2.
async fn given_rotation<S: TokenStore>(store: &S) {
    assert_eq!(store.insert_active_signing_key(&key(1)).await, Ok(true));
    let next = published(2);
    let written = store.insert_published_signing_key(&next, "kid-1").await;
    assert_eq!(written, Ok(true));
}

/// Gives the identifier and the state of each key.
async fn states<S: TokenStore>(store: &S) -> Vec<(String, SigningKeyState)> {
    let keys = store.list_signing_keys().await.unwrap();
    keys.into_iter().map(|key| (key.kid, key.state)).collect()
}

fn state(n: u8, state: SigningKeyState) -> (String, SigningKeyState) {
    (format!("kid-{n}"), state)
}

/// CRY-4, STO-18: a key reads back with each column, also the null columns.
pub async fn cry_4_insert_active_signing_key_then_list_gives_the_same_row<S: ConformanceStore>(
    case: S,
) where
    S::Store: TokenStore,
{
    let store = case.store();
    assert_eq!(store.list_live_signing_keys().await, Ok(vec![]));
    given_rotation(store).await;
    let rows = vec![key(1), published(2)];
    assert_eq!(store.list_live_signing_keys().await, Ok(rows.clone()));
    assert_eq!(store.list_signing_keys().await, Ok(rows));
}

/// CRY-13: the row of an external key has the identifier of the key, also after it stopped.
pub async fn cry_13_an_external_key_reads_back_with_no_seed<S: ConformanceStore>(case: S)
where
    S::Store: TokenStore,
{
    let store = case.store();
    let external = StoredSigningKey {
        private_key: PrivateKey::External("projects/p/keys/k".into()),
        ..key(1)
    };
    assert_eq!(store.insert_active_signing_key(&external).await, Ok(true));
    let rows = store.list_live_signing_keys().await.unwrap();
    assert_eq!(rows, core::slice::from_ref(&external));
    assert_eq!(store.revoke_signing_key("kid-1", at(9)).await, Ok(true));
    let rows = store.list_signing_keys().await.unwrap();
    assert_eq!(rows[0].private_key, external.private_key);
}

/// CRY-4: a second active key, and a key with a `kid` that exists, write nothing.
pub async fn cry_4_only_one_key_can_be_active<S: ConformanceStore>(case: S)
where
    S::Store: TokenStore,
{
    let store = case.store();
    assert_eq!(store.insert_active_signing_key(&key(1)).await, Ok(true));
    assert_eq!(store.insert_active_signing_key(&key(2)).await, Ok(false));
    assert_eq!(store.revoke_signing_key("kid-1", at(5)).await, Ok(true));
    // A revoked key never comes back.
    assert_eq!(store.insert_active_signing_key(&key(1)).await, Ok(false));
    assert_eq!(store.insert_active_signing_key(&key(2)).await, Ok(true));
    let same = StoredSigningKey {
        kid: "kid-1".into(),
        ..published(3)
    };
    let written = store.insert_published_signing_key(&same, "kid-2").await;
    assert_eq!(written, Ok(false));
}

/// TOK-2: a rotation that read an old active key writes nothing.
pub async fn tok_2_insert_published_signing_key_needs_the_expected_active_key<S: ConformanceStore>(
    case: S,
) where
    S::Store: TokenStore,
{
    let store = case.store();
    let insert = async |n, active| {
        let next = published(n);
        store.insert_published_signing_key(&next, active).await
    };
    assert_eq!(insert(2, "kid-1").await, Ok(false));
    given_rotation(store).await;
    assert_eq!(insert(3, "kid-1").await, Ok(false));
    let activated = store.activate_signing_key("kid-2", at(302), at(9000)).await;
    assert_eq!(activated, Ok(true));
    assert_eq!(insert(3, "kid-1").await, Ok(false));
    assert_eq!(insert(3, "kid-2").await, Ok(true));
}

/// TOK-2, CRY-4: the new key starts and the old key stops in one batch. The old key has no
/// seed after it.
pub async fn tok_2_activate_signing_key_changes_the_two_keys_in_one_batch<S: ConformanceStore>(
    case: S,
) where
    S::Store: TokenStore,
{
    let store = case.store();
    given_rotation(store).await;
    let unknown = store.activate_signing_key("kid-9", at(302), at(9000)).await;
    assert_eq!(unknown, Ok(false));
    assert_eq!(
        store.list_live_signing_keys().await,
        Ok(vec![key(1), published(2)])
    );
    let activated = store.activate_signing_key("kid-2", at(302), at(9000)).await;
    assert_eq!(activated, Ok(true));
    let old = StoredSigningKey {
        private_key: PrivateKey::Erased,
        state: SigningKeyState::Retiring,
        retire_at: Some(at(302)),
        remove_at: Some(at(9000)),
        ..key(1)
    };
    let new = StoredSigningKey {
        activate_at: at(302),
        ..key(2)
    };
    assert_eq!(store.list_live_signing_keys().await, Ok(vec![old, new]));
    let again = store.activate_signing_key("kid-2", at(303), at(9001)).await;
    assert_eq!(again, Ok(false));
}

/// TOK-2: after the revocation of the active key, the published key can start.
pub async fn tok_2_activate_signing_key_with_no_active_key_makes_the_published_key_active<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: TokenStore,
{
    let store = case.store();
    given_rotation(store).await;
    assert_eq!(store.revoke_signing_key("kid-1", at(5)).await, Ok(true));
    let activated = store.activate_signing_key("kid-2", at(5), at(9000)).await;
    assert_eq!(activated, Ok(true));
    let expected = [
        state(1, SigningKeyState::Retired),
        state(2, SigningKeyState::Active),
    ];
    assert_eq!(states(store).await, expected);
}

/// TOK-2: an emergency revocation retires the key at once, and it erases the seed.
pub async fn tok_2_revoke_signing_key_retires_a_key_in_each_state_one_time<S: ConformanceStore>(
    case: S,
) where
    S::Store: TokenStore,
{
    let store = case.store();
    given_rotation(store).await;
    store
        .activate_signing_key("kid-2", at(302), at(9000))
        .await
        .unwrap();
    let next = published(3);
    let written = store.insert_published_signing_key(&next, "kid-2").await;
    assert_eq!(written, Ok(true));
    for kid in ["kid-1", "kid-2", "kid-3"] {
        assert_eq!(store.revoke_signing_key(kid, at(400)).await, Ok(true));
        assert_eq!(store.revoke_signing_key(kid, at(401)).await, Ok(false));
    }
    assert_eq!(store.revoke_signing_key("kid-9", at(400)).await, Ok(false));
    assert_eq!(store.list_live_signing_keys().await, Ok(vec![]));
    let rows = store.list_signing_keys().await.unwrap();
    assert_eq!(rows.len(), 3);
    // The key 1 stopped before the revocation. Its first time stays.
    let times = [at(302), at(400), at(400)];
    for (row, retire_at) in rows.into_iter().zip(times) {
        assert_eq!(row.private_key, PrivateKey::Erased);
        assert_eq!(row.state, SigningKeyState::Retired);
        assert_eq!(row.retire_at, Some(retire_at));
        assert_eq!(row.remove_at, Some(at(400)));
    }
}

/// CRY-4: a retiring key leaves the key set at its time, and no other key changes.
pub async fn cry_4_retire_signing_keys_retires_only_the_keys_past_their_time<S: ConformanceStore>(
    case: S,
) where
    S::Store: TokenStore,
{
    let store = case.store();
    given_rotation(store).await;
    store
        .activate_signing_key("kid-2", at(302), at(9000))
        .await
        .unwrap();
    assert_eq!(store.retire_signing_keys(at(8999)).await, Ok(0));
    assert_eq!(store.retire_signing_keys(at(9000)).await, Ok(1));
    assert_eq!(store.retire_signing_keys(at(9000)).await, Ok(0));
    let expected = [
        state(1, SigningKeyState::Retired),
        state(2, SigningKeyState::Active),
    ];
    assert_eq!(states(store).await, expected);
}

/// CRY-3: only the caller that read the current blob replaces it.
pub async fn cry_3_reseal_signing_key_needs_the_expected_key_version<S: ConformanceStore>(case: S)
where
    S::Store: TokenStore,
{
    let store = case.store();
    assert_eq!(store.insert_active_signing_key(&key(1)).await, Ok(true));
    let new = sealed(8, 5);
    assert_eq!(store.reseal_signing_key("kid-1", 6, &new).await, Ok(false));
    assert_eq!(store.reseal_signing_key("kid-9", 7, &new).await, Ok(false));
    assert_eq!(store.reseal_signing_key("kid-1", 7, &new).await, Ok(true));
    let rows = store.list_live_signing_keys().await.unwrap();
    assert_eq!(rows[0].private_key, PrivateKey::Sealed(new.clone()));
    // A key with no seed gets no seed.
    store.revoke_signing_key("kid-1", at(5)).await.unwrap();
    assert_eq!(store.reseal_signing_key("kid-1", 8, &new).await, Ok(false));
}

/// CRY-3, PLT-3: the count of the rows of a root key version.
pub async fn cry_3_count_signing_keys_with_key_version_counts_the_seeds_of_the_version<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: TokenStore,
{
    let store = case.store();
    given_rotation(store).await;
    let resealed = store.reseal_signing_key("kid-2", 7, &sealed(8, 2)).await;
    assert_eq!(resealed, Ok(true));
    for (version, count) in [(7, 1), (8, 1), (9, 0)] {
        let rows = store.count_signing_keys_with_key_version(version).await;
        assert_eq!(rows, Ok(count), "version {version}");
    }
    store.revoke_signing_key("kid-1", at(5)).await.unwrap();
    assert_eq!(store.count_signing_keys_with_key_version(7).await, Ok(0));
}

/// Gives the count of `Ok(true)`. Each result must be `Ok`.
fn successes(results: &[Result<bool, pqauth_core::store::StoreError>]) -> usize {
    results
        .iter()
        .filter(|result| result.expect("each call answers"))
        .count()
}

/// TOK-2: many instances that make the first key leave one active key.
pub async fn tok_2_concurrent_first_keys_leave_one_active_key<S: ConformanceStore>(case: S)
where
    S::Store: TokenStore,
{
    let store = case.store();
    let keys: Vec<_> = (1..=8).map(key).collect();
    let calls = keys.iter().map(|key| store.insert_active_signing_key(key));
    let results = join_all(calls.collect()).await;
    assert_eq!(successes(&results), 1);
    assert_eq!(store.list_signing_keys().await.unwrap().len(), 1);
}

/// TOK-2: many instances that start a rotation leave one published key.
pub async fn tok_2_concurrent_rotations_leave_one_published_key<S: ConformanceStore>(case: S)
where
    S::Store: TokenStore,
{
    let store = case.store();
    assert_eq!(store.insert_active_signing_key(&key(1)).await, Ok(true));
    let keys: Vec<_> = (2..=9).map(published).collect();
    let inserts = keys
        .iter()
        .map(|key| store.insert_published_signing_key(key, "kid-1"));
    assert_eq!(successes(&join_all(inserts.collect()).await), 1);
    assert_eq!(store.list_signing_keys().await.unwrap().len(), 2);
}

/// TOK-2: many instances that make the published key active leave one active key.
pub async fn tok_2_concurrent_activations_give_one_success<S: ConformanceStore>(case: S)
where
    S::Store: TokenStore,
{
    let store = case.store();
    given_rotation(store).await;
    let calls = (0..8).map(|n| store.activate_signing_key("kid-2", at(302 + n), at(9000 + n)));
    assert_eq!(successes(&join_all(calls.collect()).await), 1);
    let expected = [
        state(1, SigningKeyState::Retiring),
        state(2, SigningKeyState::Active),
    ];
    assert_eq!(states(store).await, expected);
}

/// TOK-2: an activation never brings back a key that a revocation retired.
pub async fn tok_2_an_activation_and_a_revocation_at_the_same_time_leave_no_revoked_key<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: TokenStore,
{
    let store = case.store();
    given_rotation(store).await;
    let calls = vec![
        store.activate_signing_key("kid-2", at(302), at(9000)),
        store.revoke_signing_key("kid-2", at(302)),
        store.activate_signing_key("kid-2", at(302), at(9000)),
        store.revoke_signing_key("kid-2", at(302)),
    ];
    let results = join_all(calls).await;
    assert!(results.iter().all(Result::is_ok), "{results:?}");
    let rows = store.list_signing_keys().await.unwrap();
    assert_eq!(rows[1].state, SigningKeyState::Retired);
    assert_eq!(rows[1].private_key, PrivateKey::Erased);
}
