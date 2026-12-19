//! The cases of `TokenStore` of the conformance suite on D1 (QA-3), with no change of a case.
//!
//! The module also has the calls of `TokenStore` at the same time (STO-3). The tests of the SQLite
//! store in `crates/storage/sqlite/tests/kernel/tokens.rs` give the same results.

use pqauth_core::keys::SigningKeyState;
use pqauth_crypto::seal::Sealed;
use pqauth_crypto::sig::VerifyingKey;
use pqauth_store_d1::D1Store;
use pqauth_tokens::store::{PrivateKey, StoredSigningKey, TokenStore as _};
use worker::D1Database;

use crate::check::{Check, equal};
use crate::kernel::cases;
use crate::kernel_races::{REQUESTS, at, given, text};
use crate::races::race_of;
use crate::serve::Context;

/// The start of the name of each operation of this module.
pub(crate) const PREFIX: &str = "tokens_";

/// The number of the request that does a different operation. It is in the middle. Thus other
/// requests can occur before it and after it.
const MIDDLE: u8 = 4;

cases! { qa_3_d1_runs_each_case_of_the_tokens_suite, TOKENS_CASES;
    cry_4_insert_active_signing_key_then_list_gives_the_same_row,
    cry_13_an_external_key_reads_back_with_no_seed,
    cry_4_only_one_key_can_be_active,
    tok_2_insert_published_signing_key_needs_the_expected_active_key,
    tok_2_activate_signing_key_changes_the_two_keys_in_one_batch,
    tok_2_activate_signing_key_with_no_active_key_makes_the_published_key_active,
    tok_2_revoke_signing_key_retires_a_key_in_each_state_one_time,
    cry_4_retire_signing_keys_retires_only_the_keys_past_their_time,
    cry_3_reseal_signing_key_needs_the_expected_key_version,
    cry_3_count_signing_keys_with_key_version_counts_the_seeds_of_the_version,
    tok_2_concurrent_first_keys_leave_one_active_key,
    tok_2_concurrent_rotations_leave_one_published_key,
    tok_2_concurrent_activations_give_one_success,
    tok_2_an_activation_and_a_revocation_at_the_same_time_leave_no_revoked_key,
}

fn kid(n: u8) -> String {
    format!("kid-{n}")
}

/// A sealed seed under the key version `version`, with the bytes `n`.
fn seed(version: u8, n: u8) -> Sealed {
    let mut blob = vec![1, 1, 0, 0, 0, version];
    blob.extend_from_slice(&[n; 72]);
    Sealed::from_bytes(&blob)
}

/// The active key `n` with a seed under the key version 7.
fn active(n: u8) -> Check<StoredSigningKey> {
    Ok(StoredSigningKey {
        kid: kid(n),
        public_key: VerifyingKey::from_bytes(&[n; 1952]).map_err(text)?,
        private_key: PrivateKey::Sealed(seed(7, n)),
        state: SigningKeyState::Active,
        created_at: at(i64::from(n))?,
        activate_at: at(i64::from(n))?,
        retire_at: None,
        remove_at: None,
    })
}

fn published(n: u8) -> Check<StoredSigningKey> {
    Ok(StoredSigningKey {
        state: SigningKeyState::Published,
        ..active(n)?
    })
}

/// The key `n` after its stop at `retire_at`. The store erased its seed.
fn stopped(
    n: u8,
    state: SigningKeyState,
    retire_at: i64,
    remove_at: i64,
) -> Check<StoredSigningKey> {
    Ok(StoredSigningKey {
        private_key: PrivateKey::Erased,
        state,
        retire_at: Some(at(retire_at)?),
        remove_at: Some(at(remove_at)?),
        ..active(n)?
    })
}

/// Runs the operation of the request `n`. A call that wins also gives its number.
pub(crate) async fn call(db: D1Database, operation: &str, number: &str) -> Check<String> {
    let store = D1Store::new(db);
    let n: u8 = number.parse().map_err(text)?;
    let own = i64::from(n);
    let done = match operation.trim_start_matches(PREFIX) {
        "first" => store.insert_active_signing_key(&active(10 + n)?).await,
        // Each server read the active key 1. It publishes its own key and then starts it.
        "server" => {
            let next = published(10 + n)?;
            let written = store.insert_published_signing_key(&next, "kid-1").await;
            let started = store.activate_signing_key(&next.kid, at(50)?, at(60)?);
            equal(&started.await, &written)?;
            written
        }
        "revoke_next" if n == MIDDLE => {
            let revoked = store.revoke_signing_key("kid-2", at(50 + own)?).await;
            equal(&revoked, &Ok(true))?;
            return Ok("revoked".to_owned());
        }
        "activate" | "revoke_next" => {
            let remove_at = at(90 + own)?;
            store
                .activate_signing_key("kid-2", at(50 + own)?, remove_at)
                .await
        }
        "revoke" => store.revoke_signing_key("kid-1", at(50 + own)?).await,
        "seal" => {
            let new = seed(8, 100 + n);
            store.reseal_signing_key("kid-1", 7, &new).await
        }
        "retire" => return Ok(text(store.retire_signing_keys(at(90)?).await)),
        _ => return Err(format!("no operation {operation}")),
    };
    Ok(match done {
        Ok(true) => n.to_string(),
        other => text(other),
    })
}

/// Gives the number of the one request that won. Each other request must give `Ok(false)`.
pub(crate) fn winner(found: &[String]) -> Check<u8> {
    let (won, lost): (Vec<_>, Vec<_>) = found.iter().partition(|text| *text != "Ok(false)");
    equal(&(won.len(), lost.len()), &(1, 7))?;
    won.into_iter()
        .next()
        .ok_or("no request won")?
        .parse()
        .map_err(|_| text(found))
}

/// Makes the tables, the active key 1 and the published key 2.
async fn given_rotation(context: &Context) -> Check<D1Store> {
    let store = given(context).await?;
    let first = store.insert_active_signing_key(&active(1)?).await;
    equal(&first, &Ok(true))?;
    let next = published(2)?;
    let written = store.insert_published_signing_key(&next, "kid-1").await;
    equal(&written, &Ok(true))?;
    Ok(store)
}

/// Compares the keys of the store with `expected`.
async fn keys(store: &D1Store, expected: Vec<StoredSigningKey>) -> Check {
    equal(&store.list_signing_keys().await, &Ok(expected))
}

pub(crate) async fn cry_4_one_of_the_first_keys_at_the_same_time_is_written(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    let found = race_of(&context, "tokens_first", REQUESTS).await?;
    keys(&store, vec![active(10 + winner(&found)?)?]).await
}

pub(crate) async fn tok_2_one_of_the_servers_that_rotate_at_the_same_time_makes_the_next_key(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    let first = store.insert_active_signing_key(&active(1)?).await;
    equal(&first, &Ok(true))?;
    let found = race_of(&context, "tokens_server", REQUESTS).await?;
    let new = StoredSigningKey {
        activate_at: at(50)?,
        ..active(10 + winner(&found)?)?
    };
    let old = stopped(1, SigningKeyState::Retiring, 50, 60)?;
    keys(&store, vec![old, new]).await
}

pub(crate) async fn tok_2_one_of_the_activations_at_the_same_time_writes_its_times(
    context: Context,
) -> Check {
    let store = given_rotation(&context).await?;
    let found = race_of(&context, "tokens_activate", REQUESTS).await?;
    let won = i64::from(winner(&found)?);
    let new = StoredSigningKey {
        activate_at: at(50 + won)?,
        ..active(2)?
    };
    let old = stopped(1, SigningKeyState::Retiring, 50 + won, 90 + won)?;
    keys(&store, vec![old, new]).await
}

pub(crate) async fn tok_2_activations_and_a_revocation_at_the_same_time_give_the_correct_answers(
    context: Context,
) -> Check {
    let store = given_rotation(&context).await?;
    let mut found = race_of(&context, "tokens_revoke_next", REQUESTS).await?;
    // The revocation has the same answer before and after an activation.
    let revocation = found.iter().position(|text| text == "revoked");
    found.remove(revocation.ok_or("no revocation")?);
    let revoked = stopped(2, SigningKeyState::Retired, 54, 54)?;
    if found.iter().all(|text| text == "Ok(false)") {
        // The revocation was first. No activation stopped the active key.
        return keys(&store, vec![active(1)?, revoked]).await;
    }
    found.push("Ok(false)".to_owned());
    let won = i64::from(winner(&found)?);
    let old = stopped(1, SigningKeyState::Retiring, 50 + won, 90 + won)?;
    let new = StoredSigningKey {
        activate_at: at(50 + won)?,
        ..revoked
    };
    keys(&store, vec![old, new]).await
}

pub(crate) async fn tok_2_one_of_the_revocations_at_the_same_time_writes_its_time(
    context: Context,
) -> Check {
    let store = given_rotation(&context).await?;
    let found = race_of(&context, "tokens_revoke", REQUESTS).await?;
    let time = 50 + i64::from(winner(&found)?);
    let revoked = stopped(1, SigningKeyState::Retired, time, time)?;
    keys(&store, vec![revoked, published(2)?]).await
}

pub(crate) async fn cry_3_one_of_the_new_seals_at_the_same_time_is_written(
    context: Context,
) -> Check {
    let store = given_rotation(&context).await?;
    let found = race_of(&context, "tokens_seal", REQUESTS).await?;
    let resealed = StoredSigningKey {
        private_key: PrivateKey::Sealed(seed(8, 100 + winner(&found)?)),
        ..active(1)?
    };
    keys(&store, vec![resealed, published(2)?]).await
}

pub(crate) async fn cry_4_one_of_the_cleanups_at_the_same_time_counts_the_key(
    context: Context,
) -> Check {
    let store = given_rotation(&context).await?;
    let started = store.activate_signing_key("kid-2", at(50)?, at(90)?).await;
    equal(&started, &Ok(true))?;
    let found = race_of(&context, "tokens_retire", REQUESTS).await?;
    let mut expected = vec!["Ok(0)"; 7];
    expected.push("Ok(1)");
    equal(&found.iter().map(String::as_str).collect(), &expected)
}
