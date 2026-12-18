//! The cases of `ApiKeyStore` of the conformance suite on D1 (QA-3), with no change of a case.
//!
//! The module also has the calls of `ApiKeyStore` at the same time (STO-3). The tests of the SQLite
//! store in `crates/storage/sqlite/tests/kernel/api_keys.rs` give the same results.

use pqauth_api_keys::store::{ApiKeyStore as _, KeyChanges, StoredApiKey};
use pqauth_core::store::StoreError;
use pqauth_core::user::UserStore as _;
use pqauth_store_d1::D1Store;
use pqauth_types::{ApiKeyId, PrincipalId};
use worker::D1Database;

use crate::check::{Check, equal};
use crate::database::count;
use crate::kernel::cases;
use crate::kernel_races::{REQUESTS, at, digest, given, one_of, text, user_id};
use crate::races::race_of;
use crate::serve::Context;
use crate::tokens::winner;

/// The start of the name of each operation of this module.
pub(crate) const PREFIX: &str = "api_keys_";

/// The number of the request that does a different operation. It is in the middle. Thus other
/// requests can occur before it and after it.
const MIDDLE: u8 = 4;

/// The maximum count of the reads that wait for a deletion. A deletion that fails is never visible.
/// Without this limit, the test does not end. D1 permits 1000 queries in one request.
const MAX_READS: u32 = 500;

cases! { qa_3_d1_runs_each_case_of_the_api_keys_suite, API_KEYS_CASES;
    aky_1_create_api_key_then_each_find_gives_the_same_key,
    sto_18_a_key_with_null_columns_reads_back_with_none,
    aky_1_create_api_key_refuses_a_duplicate_and_writes_nothing,
    aky_1_create_api_key_stops_at_the_maximum_count_of_the_owner,
    aky_1_concurrent_creations_do_not_pass_the_maximum_count,
    sto_19_create_api_key_refuses_a_deleted_and_an_unknown_owner,
    aky_3_find_key_owner_gives_the_kind_of_a_live_principal,
    aky_3_a_principal_that_is_not_a_user_can_own_a_key,
    sto_19_no_function_gives_a_key_of_a_deleted_owner,
    sto_19_claim_expiry_notice_refuses_a_key_of_a_deleted_owner,
    aky_1_list_api_keys_gives_the_keys_of_the_owner_from_the_oldest,
    aky_1_touch_api_key_writes_only_when_the_last_use_is_old,
    aky_1_update_api_key_writes_only_the_given_fields,
    aky_1_update_api_key_refuses_an_expired_key_and_a_different_owner,
    aky_1_delete_api_key_deletes_the_key_of_the_owner_one_time,
    aky_1_count_active_api_keys_has_no_expired_key,
    aky_1_list_expiring_api_keys_gives_the_keys_that_must_get_a_notice,
    aky_1_list_expiring_api_keys_gives_batches_in_sequence,
    arc_6_exactly_one_of_n_concurrent_claims_of_a_notice_wins,
    aky_1_a_new_expiry_time_clears_the_mark_of_the_notice,
    sto_9_delete_expired_api_keys_deletes_the_old_keys_in_batches,
    sto_14_deleting_the_owner_deletes_the_keys,
    aky_3_deleting_the_creator_keeps_the_key_of_a_different_owner,
    sto_19_count_purge_counts_the_api_keys_and_their_scopes,
}

fn key_id(n: u8) -> Check<ApiKeyId> {
    ApiKeyId::new(at(0)?, [n; 10]).map_err(text)
}

fn owner() -> Check<PrincipalId> {
    Ok(user_id(1)?.into())
}

/// The two scopes that only the request `n` writes.
fn scopes(n: u8) -> Vec<String> {
    vec![format!("call{n}:read"), format!("call{n}:update")]
}

/// The key `n` of the user 1, which expires at 1000.
fn key(n: u8) -> Check<StoredApiKey> {
    Ok(StoredApiKey {
        id: key_id(n)?,
        owner_id: owner()?,
        created_by: Some(user_id(1)?),
        name: format!("key {n}"),
        display_prefix: "AbCd-_12".to_owned(),
        scopes: scopes(n),
        rate_limit: None,
        expires_at: Some(at(1000)?),
        last_used_at: None,
        created_at: at(i64::from(n))?,
    })
}

async fn create(store: &D1Store, n: u8, max: u32) -> Check<Result<bool, StoreError>> {
    Ok(store.create_api_key(&key(n)?, &digest(n), max).await)
}

/// Runs the operation of the request `n`. A call that writes also gives its number.
pub(crate) async fn call(db: D1Database, operation: &str, number: &str) -> Check<String> {
    let store = D1Store::new(db);
    let n: u8 = number.parse().map_err(text)?;
    let own = i64::from(n);
    let (owner, id) = (owner()?, key_id(50)?);
    let update = async |changes: KeyChanges| {
        let now = at(10)?;
        Ok::<_, String>(store.update_api_key(owner, id, &changes, now).await)
    };
    let done = match operation.trim_start_matches(PREFIX) {
        "create" => create(&store, n, 3).await?,
        "delete_owner" if n == MIDDLE => {
            let deleted = store.delete_user(user_id(1)?, at(1)?).await;
            equal(&deleted, &Ok(true))?;
            return Ok("deleted".to_owned());
        }
        "delete_owner" => {
            let found = create(&store, n, 50).await?;
            // After the deletion, each call must refuse the key.
            let mut reads = 0;
            while store.find_key_owner(owner).await.map_err(text)?.is_some() {
                reads += 1;
                if reads == MAX_READS {
                    return Err("the deletion of the owner is not visible".to_owned());
                }
            }
            let refused = create(&store, 10 + n, 50).await?;
            equal(&refused, &Err(StoreError::Deleted))?;
            found
        }
        // The first change makes the key expired for each other change.
        "end" => {
            update(KeyChanges {
                name: Some(format!("call {n}")),
                scopes: Some(scopes(n)),
                rate_limit: Some(Some(10 + u32::from(n))),
                expires_at: Some(Some(at(10)?)),
            })
            .await?
        }
        "delete_key" if n == MIDDLE => {
            equal(&store.delete_api_key(owner, id).await, &Ok(true))?;
            return Ok("deleted".to_owned());
        }
        "scopes" | "delete_key" => {
            let changes = || KeyChanges {
                name: Some(format!("call {n}")),
                scopes: Some(scopes(n)),
                ..KeyChanges::default()
            };
            let found = update(changes()).await?;
            if operation.ends_with("delete_key") {
                // After the deletion, each call must refuse the change.
                let found_key = async || store.find_api_key(owner, id).await.map_err(text);
                let mut reads = 0;
                while found != Ok(false) && found_key().await?.is_some() {
                    reads += 1;
                    if reads == MAX_READS {
                        return Err("the deletion of the key is not visible".to_owned());
                    }
                }
                equal(&found_key().await?, &None)?;
                equal(&update(changes()).await?, &Ok(false))?;
            }
            found
        }
        "delete" => store.delete_api_key(owner, id).await,
        "touch" => store.touch_api_key(id, at(100 + own)?, at(40)?).await,
        "notice" => {
            let claim = store.claim_expiry_notice(id, at(1000)?, at(900)?);
            return Ok(text(claim.await));
        }
        "cleanup" => return Ok(text(store.delete_expired_api_keys(at(1000)?, 3).await)),
        _ => return Err(format!("no operation {operation}")),
    };
    Ok(match done {
        Ok(true) => n.to_string(),
        other => text(other),
    })
}

/// Makes the tables, the user 1 and the key 50.
async fn given_key(context: &Context) -> Check<D1Store> {
    let store = given(context).await?;
    equal(&create(&store, 50, 50).await?, &Ok(true))?;
    Ok(store)
}

/// Compares the keys of the user 1 with `expected`. No other scope is in the table.
async fn keys(context: &Context, store: &D1Store, expected: Vec<StoredApiKey>) -> Check {
    let scopes = expected.iter().map(|key| key.scopes.len()).sum::<usize>();
    equal(&store.list_api_keys(owner()?).await, &Ok(expected))?;
    let rows = count(&context.db, "pqauth_api_key_scopes").await?;
    equal(&usize::try_from(rows), &Ok(scopes))
}

/// Gives the key of each request that gave its number.
fn written(found: &[String]) -> Check<Vec<StoredApiKey>> {
    let numbers = found.iter().filter_map(|text| text.parse().ok());
    numbers.map(key).collect()
}

pub(crate) async fn aky_1_creations_at_the_same_time_stop_at_the_maximum_count(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    let found = race_of(&context, "api_keys_create", REQUESTS).await?;
    let refused = found.iter().filter(|text| *text == "Ok(false)").count();
    let written = written(&found)?;
    equal(&(written.len(), refused), &(3, 5))?;
    keys(&context, &store, written).await
}

pub(crate) async fn sto_19_creations_and_the_deletion_of_the_owner_give_the_correct_answers(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    let found = race_of(&context, "api_keys_delete_owner", REQUESTS).await?;
    let refused = found.iter().filter(|text| *text == "Err(Deleted)").count();
    let written = written(&found)?;
    equal(&(written.len() + refused), &7)?;
    // A key is there only if its call wrote it. The restore shows the keys again.
    equal(&store.list_api_keys(owner()?).await, &Ok(vec![]))?;
    equal(&store.restore_user(user_id(1)?).await, &Ok(true))?;
    keys(&context, &store, written).await
}

pub(crate) async fn aky_1_one_of_the_changes_that_end_the_key_at_the_same_time_is_written(
    context: Context,
) -> Check {
    let store = given_key(&context).await?;
    let found = race_of(&context, "api_keys_end", REQUESTS).await?;
    let won = winner(&found)?;
    let expected = StoredApiKey {
        name: format!("call {won}"),
        scopes: scopes(won),
        rate_limit: Some(10 + u32::from(won)),
        expires_at: Some(at(10)?),
        ..key(50)?
    };
    keys(&context, &store, vec![expected]).await
}

pub(crate) async fn aky_1_changes_of_the_scopes_at_the_same_time_leave_the_scopes_of_one_change(
    context: Context,
) -> Check {
    let store = given_key(&context).await?;
    let found = race_of(&context, "api_keys_scopes", REQUESTS).await?;
    equal(&found, &(0..REQUESTS).map(|n| n.to_string()).collect())?;
    let last = store.find_api_key(owner()?, key_id(50)?).await;
    let name = last.map_err(text)?.ok_or("no key")?.name;
    // The name shows the last change.
    let n = name.trim_start_matches("call ").parse().map_err(text)?;
    let expected = StoredApiKey {
        name,
        scopes: scopes(n),
        ..key(50)?
    };
    keys(&context, &store, vec![expected]).await
}

pub(crate) async fn aky_1_changes_and_a_deletion_of_a_key_at_the_same_time_leave_no_row(
    context: Context,
) -> Check {
    let store = given_key(&context).await?;
    let found = race_of(&context, "api_keys_delete_key", REQUESTS).await?;
    let refused = found.iter().filter(|text| *text == "Ok(false)").count();
    equal(&(written(&found)?.len() + refused), &7)?;
    keys(&context, &store, vec![]).await
}

pub(crate) async fn aky_1_one_of_the_deletions_at_the_same_time_deletes_the_key(
    context: Context,
) -> Check {
    let store = given_key(&context).await?;
    let found = race_of(&context, "api_keys_delete", REQUESTS).await?;
    winner(&found)?;
    keys(&context, &store, vec![]).await
}

pub(crate) async fn aky_1_one_of_the_uses_at_the_same_time_writes_the_last_use(
    context: Context,
) -> Check {
    let store = given_key(&context).await?;
    let found = race_of(&context, "api_keys_touch", REQUESTS).await?;
    let used = StoredApiKey {
        last_used_at: Some(at(100 + i64::from(winner(&found)?))?),
        ..key(50)?
    };
    keys(&context, &store, vec![used]).await
}

pub(crate) async fn arc_6_one_of_the_claims_of_a_notice_at_the_same_time_wins(
    context: Context,
) -> Check {
    given_key(&context).await?;
    let found = race_of(&context, "api_keys_notice", REQUESTS).await?;
    equal(&found, &one_of("Ok(true)", "Ok(false)"))
}

pub(crate) async fn sto_9_the_cleanups_at_the_same_time_count_each_expired_key_one_time(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    for n in 0..8 {
        equal(&create(&store, n, 50).await?, &Ok(true))?;
    }
    let found = race_of(&context, "api_keys_cleanup", REQUESTS).await?;
    let mut expected = vec!["Ok(0)"; 5];
    // The count has no scope that the cascade deleted.
    expected.extend(["Ok(2)", "Ok(3)", "Ok(3)"]);
    equal(&found.iter().map(String::as_str).collect(), &expected)?;
    keys(&context, &store, vec![]).await
}
