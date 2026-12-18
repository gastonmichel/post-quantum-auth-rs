//! The cases of `ApiKeyStore` (AKY-1, AKY-3).

use pqauth_api_keys::store::{ApiKeyStore, KeyChanges, StoredApiKey};
use pqauth_core::contracts::KeyOwner;
use pqauth_core::store::StoreError;
use pqauth_core::user::{TableRows, UserStore as _};
use pqauth_types::{ApiKeyId, PrincipalId, PrincipalKind, UserId};

use super::ConformanceStore;
use super::fixtures::{at, digest, given_user, user_id};
use super::join::join_all;

/// The name of each case that uses the feature of the API keys (AKY-1, STO-2).
pub const API_KEYS_CASES: &[&str] = &[
    "aky_1_create_api_key_then_each_find_gives_the_same_key",
    "sto_18_a_key_with_null_columns_reads_back_with_none",
    "aky_1_create_api_key_refuses_a_duplicate_and_writes_nothing",
    "aky_1_create_api_key_stops_at_the_maximum_count_of_the_owner",
    "aky_1_concurrent_creations_do_not_pass_the_maximum_count",
    "sto_19_create_api_key_refuses_a_deleted_and_an_unknown_owner",
    "aky_3_find_key_owner_gives_the_kind_of_a_live_principal",
    "aky_3_a_principal_that_is_not_a_user_can_own_a_key",
    "sto_19_no_function_gives_a_key_of_a_deleted_owner",
    "sto_19_claim_expiry_notice_refuses_a_key_of_a_deleted_owner",
    "aky_1_list_api_keys_gives_the_keys_of_the_owner_from_the_oldest",
    "aky_1_touch_api_key_writes_only_when_the_last_use_is_old",
    "aky_1_update_api_key_writes_only_the_given_fields",
    "aky_1_update_api_key_refuses_an_expired_key_and_a_different_owner",
    "aky_1_delete_api_key_deletes_the_key_of_the_owner_one_time",
    "aky_1_count_active_api_keys_has_no_expired_key",
    "aky_1_list_expiring_api_keys_gives_the_keys_that_must_get_a_notice",
    "aky_1_list_expiring_api_keys_gives_batches_in_sequence",
    "arc_6_exactly_one_of_n_concurrent_claims_of_a_notice_wins",
    "aky_1_a_new_expiry_time_clears_the_mark_of_the_notice",
    "sto_9_delete_expired_api_keys_deletes_the_old_keys_in_batches",
    "sto_14_deleting_the_owner_deletes_the_keys",
    "aky_3_deleting_the_creator_keeps_the_key_of_a_different_owner",
    "sto_19_count_purge_counts_the_api_keys_and_their_scopes",
];

const DAY: i64 = 86_400;

fn key_id(n: u8) -> ApiKeyId {
    ApiKeyId::new(at(0), [n; 10]).unwrap()
}

/// The key `n` of `user`, created at `at(n)`, with each column.
fn key(n: u8, user: UserId) -> StoredApiKey {
    StoredApiKey {
        id: key_id(n),
        owner_id: user.into(),
        created_by: Some(user),
        name: format!("Key {n} é"),
        display_prefix: String::from("AbCd-_12"),
        scopes: vec![String::from("project:read"), String::from("project:update")],
        rate_limit: Some(60),
        expires_at: Some(at(90 * DAY)),
        last_used_at: None,
        created_at: at(i64::from(n)),
    }
}

/// Writes `key` with the digest `n`.
async fn given_key<S: ApiKeyStore>(store: &S, n: u8, key: &StoredApiKey) {
    let written = store.create_api_key(key, &digest(n), 50).await;
    assert_eq!(written, Ok(true));
}

/// AKY-1, STO-15: the find by digest, the find by identifier and the list give the key that
/// the caller wrote, with its scopes.
pub async fn aky_1_create_api_key_then_each_find_gives_the_same_key<S: ConformanceStore>(case: S)
where
    S::Store: ApiKeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let written = key(1, ada.id);
    given_key(store, 1, &written).await;
    let owner = KeyOwner::from(ada.id);
    let found = store.find_api_key_by_digest(&digest(1)).await;
    assert_eq!(found, Ok(Some((written.clone(), owner.clone()))));
    assert_eq!(store.find_api_key_by_digest(&digest(2)).await, Ok(None));
    let found = store.find_api_key(owner.id, written.id).await;
    assert_eq!(found, Ok(Some(written.clone())));
    assert_eq!(store.find_api_key(owner.id, key_id(2)).await, Ok(None));
    assert_eq!(store.list_api_keys(owner.id).await, Ok(vec![written]));
}

/// STO-18: each column that can be null reads back as `None`.
pub async fn sto_18_a_key_with_null_columns_reads_back_with_none<S: ConformanceStore>(case: S)
where
    S::Store: ApiKeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bare = StoredApiKey {
        created_by: None,
        rate_limit: None,
        expires_at: None,
        ..key(1, ada.id)
    };
    given_key(store, 1, &bare).await;
    let found = store.find_api_key(ada.id.into(), bare.id).await;
    assert_eq!(found, Ok(Some(bare)));
}

/// STO-3: a key with an identifier or a digest that exists, and a key with an unknown
/// creator, write nothing.
pub async fn aky_1_create_api_key_refuses_a_duplicate_and_writes_nothing<S: ConformanceStore>(
    case: S,
) where
    S::Store: ApiKeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    given_key(store, 1, &key(1, ada.id)).await;
    let same_id = store.create_api_key(&key(1, ada.id), &digest(2), 50).await;
    assert_eq!(same_id, Err(StoreError::Constraint));
    let same_digest = store.create_api_key(&key(2, ada.id), &digest(1), 50).await;
    assert_eq!(same_digest, Err(StoreError::Constraint));
    let unknown_creator = StoredApiKey {
        created_by: Some(user_id(9)),
        ..key(3, ada.id)
    };
    let refused = store.create_api_key(&unknown_creator, &digest(3), 50).await;
    assert_eq!(refused, Err(StoreError::Constraint));
    let list = store.list_api_keys(ada.id.into()).await;
    assert_eq!(list, Ok(vec![key(1, ada.id)]));
}

/// AKY-1: the statement counts the keys of the owner only. An expired key counts.
pub async fn aky_1_create_api_key_stops_at_the_maximum_count_of_the_owner<S: ConformanceStore>(
    case: S,
) where
    S::Store: ApiKeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let expired = StoredApiKey {
        expires_at: Some(at(2)),
        ..key(1, ada.id)
    };
    given_key(store, 1, &expired).await;
    given_key(store, 5, &key(5, bob.id)).await;
    let create = async |n| store.create_api_key(&key(n, ada.id), &digest(n), 2).await;
    assert_eq!(create(2).await, Ok(true));
    assert_eq!(create(3).await, Ok(false));
    assert_eq!(store.find_api_key_by_digest(&digest(3)).await, Ok(None));
    assert_eq!(store.list_api_keys(ada.id.into()).await.unwrap().len(), 2);
    let deleted = store.delete_api_key(ada.id.into(), key_id(1)).await;
    assert_eq!(deleted, Ok(true));
    assert_eq!(create(3).await, Ok(true));
}

/// AKY-1: creations at the same time do not pass the maximum count.
pub async fn aky_1_concurrent_creations_do_not_pass_the_maximum_count<S: ConformanceStore>(case: S)
where
    S::Store: ApiKeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let keys: Vec<_> = (1..=8).map(|n| (key(n, ada.id), digest(n))).collect();
    let calls = keys
        .iter()
        .map(|(key, digest)| store.create_api_key(key, digest, 3));
    let results = join_all(calls.collect()).await;
    let written = results.iter().filter(|result| **result == Ok(true));
    assert_eq!(written.count(), 3);
    let refused = results.iter().filter(|result| **result == Ok(false));
    assert_eq!(refused.count(), 5);
    assert_eq!(store.list_api_keys(ada.id.into()).await.unwrap().len(), 3);
}

/// STO-19: a deleted owner and an unknown owner get no key.
pub async fn sto_19_create_api_key_refuses_a_deleted_and_an_unknown_owner<S: ConformanceStore>(
    case: S,
) where
    S::Store: ApiKeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    case.mark_user_deleted(ada.id, at(1)).await;
    let of_deleted = store.create_api_key(&key(1, ada.id), &digest(1), 50).await;
    assert_eq!(of_deleted, Err(StoreError::Deleted));
    let unknown = StoredApiKey {
        created_by: None,
        ..key(2, user_id(9))
    };
    let of_unknown = store.create_api_key(&unknown, &digest(2), 50).await;
    assert_eq!(of_unknown, Err(StoreError::Deleted));
}

/// Writes the principal `n` of the kind `organization`.
async fn given_organization<S: ConformanceStore>(case: &S, n: u8) -> KeyOwner {
    let kind: PrincipalKind = "organization".parse().unwrap();
    // The store refuses the user row. The principal row stays (STO-20).
    assert!(!case.insert_user_row_of_kind(user_id(n), &kind).await);
    KeyOwner {
        id: PrincipalId::from(user_id(n)),
        kind,
    }
}

/// AKY-3: the kind of the owner comes from the row of the principal.
pub async fn aky_3_find_key_owner_gives_the_kind_of_a_live_principal<S: ConformanceStore>(case: S)
where
    S::Store: ApiKeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let owner = KeyOwner::from(ada.id);
    let organization = given_organization(&case, 8).await;
    assert_eq!(
        store.find_key_owner(owner.id).await,
        Ok(Some(owner.clone()))
    );
    let found = store.find_key_owner(organization.id).await;
    assert_eq!(found, Ok(Some(organization)));
    assert_eq!(store.find_key_owner(user_id(9).into()).await, Ok(None));
    case.mark_user_deleted(ada.id, at(1)).await;
    assert_eq!(store.find_key_owner(owner.id).await, Ok(None));
}

/// AKY-3, STO-20: the owner of a key can be a principal of each kind.
pub async fn aky_3_a_principal_that_is_not_a_user_can_own_a_key<S: ConformanceStore>(case: S)
where
    S::Store: ApiKeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let organization = given_organization(&case, 8).await;
    let written = StoredApiKey {
        owner_id: organization.id,
        ..key(1, ada.id)
    };
    given_key(store, 1, &written).await;
    let found = store.find_api_key_by_digest(&digest(1)).await;
    assert_eq!(found, Ok(Some((written, organization))));
    assert_eq!(store.list_api_keys(ada.id.into()).await, Ok(Vec::new()));
}

/// STO-19: while the owner is deleted, no function gives or changes its keys. After a
/// restore, the owner has the keys again.
pub async fn sto_19_no_function_gives_a_key_of_a_deleted_owner<S: ConformanceStore>(case: S)
where
    S::Store: ApiKeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let owner = PrincipalId::from(ada.id);
    let written = StoredApiKey {
        expires_at: Some(at(10 * DAY)),
        ..key(1, ada.id)
    };
    given_key(store, 1, &written).await;
    assert_eq!(store.delete_user(ada.id, at(5)).await, Ok(true));

    assert_eq!(store.find_api_key_by_digest(&digest(1)).await, Ok(None));
    assert_eq!(store.find_api_key(owner, written.id).await, Ok(None));
    assert_eq!(store.list_api_keys(owner).await, Ok(Vec::new()));
    assert_eq!(store.count_active_api_keys(owner, at(6)).await, Ok(0));
    let changes = KeyChanges {
        name: Some(String::from("new")),
        scopes: Some(vec![String::from("project:delete")]),
        ..KeyChanges::default()
    };
    let updated = store
        .update_api_key(owner, written.id, &changes, at(6))
        .await;
    assert_eq!(updated, Ok(false));
    assert_eq!(store.delete_api_key(owner, written.id).await, Ok(false));
    let expiring = store
        .list_expiring_api_keys(at(9 * DAY), at(16 * DAY), None, 10)
        .await;
    assert_eq!(expiring, Ok(Vec::new()));

    assert_eq!(store.restore_user(ada.id).await, Ok(true));
    let found = store.find_api_key_by_digest(&digest(1)).await;
    assert_eq!(found, Ok(Some((written, KeyOwner::from(ada.id)))));
}

/// STO-19, ARC-6: while the owner is deleted, no caller gets the notice, and the store writes no
/// mark. The owner is a user or an organization. After a restore, a caller gets the notice.
pub async fn sto_19_claim_expiry_notice_refuses_a_key_of_a_deleted_owner<S: ConformanceStore>(
    case: S,
) where
    S::Store: ApiKeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let organization = given_organization(&case, 8).await;
    let of_organization = StoredApiKey {
        owner_id: organization.id,
        ..key(2, ada.id)
    };
    given_key(store, 1, &key(1, ada.id)).await;
    given_key(store, 2, &of_organization).await;
    let claim = async |n| {
        let (expires_at, now) = (at(90 * DAY), at(85 * DAY));
        store.claim_expiry_notice(key_id(n), expires_at, now).await
    };
    assert_eq!(store.delete_user(ada.id, at(5)).await, Ok(true));
    assert_eq!(claim(1).await, Ok(false));
    // The creator of this key is deleted, but its owner is not deleted.
    assert_eq!(claim(2).await, Ok(true));
    assert_eq!(store.restore_user(ada.id).await, Ok(true));
    assert_eq!(claim(1).await, Ok(true));

    let of_organization = StoredApiKey {
        id: key_id(3),
        ..of_organization
    };
    given_key(store, 3, &of_organization).await;
    // The principal of the organization 8 has the identifier of the user 8.
    case.mark_user_deleted(user_id(8), at(6)).await;
    assert_eq!(claim(3).await, Ok(false));
}

/// AKY-1: the list has the keys of one owner, also the expired keys, from the oldest.
pub async fn aky_1_list_api_keys_gives_the_keys_of_the_owner_from_the_oldest<S: ConformanceStore>(
    case: S,
) where
    S::Store: ApiKeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let first = StoredApiKey {
        created_at: at(1),
        scopes: vec![String::from("project:read")],
        ..key(3, ada.id)
    };
    let second = StoredApiKey {
        created_at: at(2),
        expires_at: Some(at(3)),
        ..key(1, ada.id)
    };
    given_key(store, 1, &second).await;
    given_key(store, 2, &key(2, bob.id)).await;
    given_key(store, 3, &first).await;
    let list = store.list_api_keys(ada.id.into()).await;
    assert_eq!(list, Ok(vec![first, second]));
}

/// AKY-1: the last use changes one time in an interval.
pub async fn aky_1_touch_api_key_writes_only_when_the_last_use_is_old<S: ConformanceStore>(case: S)
where
    S::Store: ApiKeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let id = key_id(1);
    given_key(store, 1, &key(1, ada.id)).await;
    given_key(store, 2, &key(2, ada.id)).await;
    assert_eq!(store.touch_api_key(id, at(100), at(40)).await, Ok(true));
    assert_eq!(store.touch_api_key(id, at(159), at(99)).await, Ok(false));
    let last_use = async |id| {
        let found = store.find_api_key(ada.id.into(), id).await;
        found.unwrap().unwrap().last_used_at
    };
    assert_eq!(last_use(id).await, Some(at(100)));
    assert_eq!(store.touch_api_key(id, at(160), at(100)).await, Ok(true));
    assert_eq!(last_use(id).await, Some(at(160)));
    assert_eq!(last_use(key_id(2)).await, None);
    let unknown = store.touch_api_key(key_id(9), at(160), at(100)).await;
    assert_eq!(unknown, Ok(false));
}

/// AKY-1: a change writes only its fields. Thus two changes at the same time keep both values.
pub async fn aky_1_update_api_key_writes_only_the_given_fields<S: ConformanceStore>(case: S)
where
    S::Store: ApiKeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let mut expected = key(1, ada.id);
    given_key(store, 1, &expected).await;
    given_key(store, 2, &key(2, ada.id)).await;
    let update = async |changes: KeyChanges| {
        let changed = store
            .update_api_key(ada.id.into(), key_id(1), &changes, at(10))
            .await;
        assert_eq!(changed, Ok(true));
        let found = store.find_api_key(ada.id.into(), key_id(1)).await;
        found.unwrap().unwrap()
    };
    let found = update(KeyChanges {
        name: Some(String::from("new")),
        ..KeyChanges::default()
    })
    .await;
    expected.name = String::from("new");
    assert_eq!(found, expected);

    let found = update(KeyChanges {
        scopes: Some(vec![String::from("project:delete"), String::from("a:b")]),
        ..KeyChanges::default()
    })
    .await;
    expected.scopes = vec![String::from("a:b"), String::from("project:delete")];
    assert_eq!(found, expected);

    let found = update(KeyChanges {
        rate_limit: Some(Some(5)),
        expires_at: Some(Some(at(50 * DAY))),
        ..KeyChanges::default()
    })
    .await;
    expected.rate_limit = Some(5);
    expected.expires_at = Some(at(50 * DAY));
    assert_eq!(found, expected);

    let found = update(KeyChanges {
        rate_limit: Some(None),
        expires_at: Some(None),
        ..KeyChanges::default()
    })
    .await;
    expected.rate_limit = None;
    expected.expires_at = None;
    assert_eq!(found, expected);

    let other = store.find_api_key(ada.id.into(), key_id(2)).await;
    assert_eq!(other, Ok(Some(key(2, ada.id))));
}

/// AKY-1, ARC-6: the batch examines the owner and the expiry. A refused change writes nothing,
/// and it keeps the scopes.
pub async fn aky_1_update_api_key_refuses_an_expired_key_and_a_different_owner<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: ApiKeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let written = StoredApiKey {
        expires_at: Some(at(100)),
        ..key(1, ada.id)
    };
    given_key(store, 1, &written).await;
    let changes = KeyChanges {
        name: Some(String::from("new")),
        scopes: Some(vec![String::from("project:delete")]),
        rate_limit: Some(None),
        expires_at: Some(Some(at(50 * DAY))),
    };
    let update = async |owner: UserId, id, now| {
        let owner = owner.into();
        store.update_api_key(owner, id, &changes, at(now)).await
    };
    assert_eq!(update(bob.id, key_id(1), 10).await, Ok(false));
    assert_eq!(update(ada.id, key_id(9), 10).await, Ok(false));
    assert_eq!(update(ada.id, key_id(1), 100).await, Ok(false));
    let found = store.find_api_key(ada.id.into(), key_id(1)).await;
    assert_eq!(found, Ok(Some(written)));
    assert_eq!(update(ada.id, key_id(1), 99).await, Ok(true));
}

/// AKY-1: only the owner revokes a key.
pub async fn aky_1_delete_api_key_deletes_the_key_of_the_owner_one_time<S: ConformanceStore>(
    case: S,
) where
    S::Store: ApiKeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    given_key(store, 1, &key(1, ada.id)).await;
    let delete = async |owner: UserId| store.delete_api_key(owner.into(), key_id(1)).await;
    assert_eq!(delete(bob.id).await, Ok(false));
    assert!(
        store
            .find_api_key_by_digest(&digest(1))
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(delete(ada.id).await, Ok(true));
    assert_eq!(store.find_api_key_by_digest(&digest(1)).await, Ok(None));
    assert_eq!(delete(ada.id).await, Ok(false));
}

/// AKY-1: the count has the keys of the owner that are not expired.
pub async fn aky_1_count_active_api_keys_has_no_expired_key<S: ConformanceStore>(case: S)
where
    S::Store: ApiKeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    given_key(store, 1, &key(1, ada.id)).await;
    let expires_soon = StoredApiKey {
        expires_at: Some(at(100)),
        ..key(2, ada.id)
    };
    given_key(store, 2, &expires_soon).await;
    let no_expiry = StoredApiKey {
        expires_at: None,
        ..key(3, ada.id)
    };
    given_key(store, 3, &no_expiry).await;
    given_key(store, 4, &key(4, bob.id)).await;
    let count = async |now| store.count_active_api_keys(ada.id.into(), at(now)).await;
    assert_eq!(count(99).await, Ok(3));
    assert_eq!(count(100).await, Ok(2));
    assert_eq!(count(1_000 * DAY).await, Ok(1));
}

/// AKY-1: a key gets a notice if it expires in the interval, and if its life is longer than
/// the interval.
pub async fn aky_1_list_expiring_api_keys_gives_the_keys_that_must_get_a_notice<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: ApiKeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let given = async |n: u8, created: i64, expires: Option<i64>| {
        let key = StoredApiKey {
            created_at: at(created),
            expires_at: expires.map(at),
            ..key(n, ada.id)
        };
        given_key(store, n, &key).await;
    };
    let now = 100 * DAY;
    let until = 107 * DAY;
    given(1, 0, Some(now)).await;
    given(2, 0, Some(now + 1)).await;
    given(3, 0, Some(until)).await;
    given(4, 0, Some(until + 1)).await;
    given(5, 0, None).await;
    // The life is 7 days, and then 7 days and one second.
    given(6, now - 5, Some(until - 5)).await;
    given(7, now - 6, Some(until - 5)).await;
    let list = store
        .list_expiring_api_keys(at(now), at(until), None, 10)
        .await
        .unwrap();
    let ids: Vec<_> = list.iter().map(|key| key.id).collect();
    assert_eq!(ids, [key_id(2), key_id(3), key_id(7)]);
    assert_eq!(list[0].owner, KeyOwner::from(ada.id));
    assert_eq!(list[0].created_by, Some(ada.id));
    assert_eq!(list[0].name, "Key 2 é");
    assert_eq!(list[0].display_prefix, "AbCd-_12");
    assert_eq!(list[0].expires_at, at(now + 1));
}

/// STO-9: the caller reads the keys in batches with the last identifier.
pub async fn aky_1_list_expiring_api_keys_gives_batches_in_sequence<S: ConformanceStore>(case: S)
where
    S::Store: ApiKeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    for n in [3, 1, 2] {
        given_key(store, n, &key(n, ada.id)).await;
    }
    let batch = async |after| {
        let (now, until) = (at(85 * DAY), at(92 * DAY));
        let list = store.list_expiring_api_keys(now, until, after, 2).await;
        list.unwrap().iter().map(|key| key.id).collect::<Vec<_>>()
    };
    assert_eq!(batch(None).await, [key_id(1), key_id(2)]);
    assert_eq!(batch(Some(key_id(2))).await, [key_id(3)]);
    assert_eq!(batch(Some(key_id(3))).await, []);
}

/// ARC-6: of many instances, one gets the claim of a notice.
pub async fn arc_6_exactly_one_of_n_concurrent_claims_of_a_notice_wins<S: ConformanceStore>(case: S)
where
    S::Store: ApiKeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    given_key(store, 1, &key(1, ada.id)).await;
    let expires_at = at(90 * DAY);
    let now = at(85 * DAY);
    let stale = store
        .claim_expiry_notice(key_id(1), at(80 * DAY), now)
        .await;
    assert_eq!(stale, Ok(false));
    let claims = (0..8).map(|_| store.claim_expiry_notice(key_id(1), expires_at, now));
    let results = join_all(claims.collect()).await;
    let won = results.iter().filter(|result| **result == Ok(true));
    assert_eq!(won.count(), 1);
    let list = store
        .list_expiring_api_keys(now, at(92 * DAY), None, 10)
        .await;
    assert_eq!(list, Ok(Vec::new()));
    let unknown = store.claim_expiry_notice(key_id(9), expires_at, now).await;
    assert_eq!(unknown, Ok(false));
}

/// AKY-1: the mark belongs to one expiry time. The same time again keeps the mark.
pub async fn aky_1_a_new_expiry_time_clears_the_mark_of_the_notice<S: ConformanceStore>(case: S)
where
    S::Store: ApiKeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    given_key(store, 1, &key(1, ada.id)).await;
    let (now, until) = (at(85 * DAY), at(92 * DAY));
    let claimed = store
        .claim_expiry_notice(key_id(1), at(90 * DAY), now)
        .await;
    assert_eq!(claimed, Ok(true));
    let change = async |changes: KeyChanges| {
        let owner = ada.id.into();
        let changed = store.update_api_key(owner, key_id(1), &changes, now).await;
        assert_eq!(changed, Ok(true));
        let list = store.list_expiring_api_keys(now, until, None, 10).await;
        list.unwrap().len()
    };
    let renamed = KeyChanges {
        name: Some(String::from("new")),
        ..KeyChanges::default()
    };
    assert_eq!(change(renamed).await, 0);
    let expires = |seconds| KeyChanges {
        expires_at: Some(Some(at(seconds))),
        ..KeyChanges::default()
    };
    assert_eq!(change(expires(90 * DAY)).await, 0);
    assert_eq!(change(expires(91 * DAY)).await, 1);
}

/// STO-9, AKY-1: the deletion removes the keys that expired at the limit or earlier.
pub async fn sto_9_delete_expired_api_keys_deletes_the_old_keys_in_batches<S: ConformanceStore>(
    case: S,
) where
    S::Store: ApiKeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    for (n, expires) in [
        (1, Some(8)),
        (2, Some(9)),
        (3, Some(10)),
        (4, Some(11)),
        (5, None),
    ] {
        let key = StoredApiKey {
            expires_at: expires.map(at),
            ..key(n, ada.id)
        };
        given_key(store, n, &key).await;
    }
    assert_eq!(store.delete_expired_api_keys(at(10), 2).await, Ok(2));
    assert_eq!(store.delete_expired_api_keys(at(10), 2).await, Ok(1));
    assert_eq!(store.delete_expired_api_keys(at(10), 2).await, Ok(0));
    let left = store.list_api_keys(ada.id.into()).await.unwrap();
    let left: Vec<_> = left.iter().map(|key| key.id).collect();
    assert_eq!(left, [key_id(4), key_id(5)]);
}

/// STO-14, AKY-3: the purge of the owner deletes its keys.
pub async fn sto_14_deleting_the_owner_deletes_the_keys<S: ConformanceStore>(case: S)
where
    S::Store: ApiKeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let organization = given_organization(&case, 8).await;
    given_key(store, 1, &key(1, ada.id)).await;
    let of_organization = StoredApiKey {
        owner_id: organization.id,
        ..key(2, ada.id)
    };
    given_key(store, 2, &of_organization).await;
    case.delete_principal(ada.id.into()).await;
    assert_eq!(store.find_api_key_by_digest(&digest(1)).await, Ok(None));
    case.delete_principal(organization.id).await;
    assert_eq!(store.find_api_key_by_digest(&digest(2)).await, Ok(None));
    // The identifiers and the digests are free, thus the rows are gone.
    let bob = given_user(store, 2).await;
    given_key(store, 1, &key(1, bob.id)).await;
    given_key(store, 2, &key(2, bob.id)).await;
}

/// AKY-3: the purge of the creator clears `created_by`, and the key stays.
pub async fn aky_3_deleting_the_creator_keeps_the_key_of_a_different_owner<S: ConformanceStore>(
    case: S,
) where
    S::Store: ApiKeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let organization = given_organization(&case, 8).await;
    let written = StoredApiKey {
        owner_id: organization.id,
        ..key(1, ada.id)
    };
    given_key(store, 1, &written).await;
    case.delete_principal(ada.id.into()).await;
    let expected = StoredApiKey {
        created_by: None,
        ..written
    };
    let found = store.find_api_key_by_digest(&digest(1)).await;
    assert_eq!(found, Ok(Some((expected, organization))));
}

/// STO-19: the plan of a purge counts the keys that the user owns, and their scopes.
pub async fn sto_19_count_purge_counts_the_api_keys_and_their_scopes<S: ConformanceStore>(case: S)
where
    S::Store: ApiKeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    given_key(store, 1, &key(1, ada.id)).await;
    given_key(store, 2, &key(2, ada.id)).await;
    // The purge of the creator does not delete this key.
    let of_bob = StoredApiKey {
        created_by: Some(ada.id),
        ..key(3, bob.id)
    };
    given_key(store, 3, &of_bob).await;
    case.mark_user_deleted(ada.id, at(1)).await;
    let plan = store.count_purge(ada.id).await.unwrap().unwrap();
    for (table, rows) in [("pqauth_api_keys", 2), ("pqauth_api_key_scopes", 4)] {
        assert!(plan.contains(&TableRows { table, rows }), "{plan:?}");
    }
}
