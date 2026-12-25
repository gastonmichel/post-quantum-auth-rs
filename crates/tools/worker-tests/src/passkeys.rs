//! The cases of `PasskeyStore` of the conformance suite on D1 (QA-3), with no change of a case.
//!
//! The module also has the calls of `PasskeyStore` at the same time (PKY-4, STO-3), and a
//! passkey row that pqauth cannot read. The tests of the SQLite store in
//! `crates/storage/sqlite/tests/kernel/passkeys.rs` give the same results.

use std::collections::BTreeSet;

use pqauth_core::store::StoreError;
use pqauth_passkeys::store::{
    DEFAULT_MAX_PASSKEYS, PasskeyCreated, PasskeyStore as _, PasskeyUse, StoredPasskey,
};
use pqauth_store_d1::D1Store;
use pqauth_types::PasskeyId;
use worker::D1Database;

use crate::check::{Check, equal};
use crate::database::{Value, count, query};
use crate::kernel::cases;
use crate::kernel_races::{REQUESTS, at, given, one_of, text, user_id};
use crate::races::race_of;
use crate::serve::Context;

/// The start of the name of each operation of this module.
pub(crate) const PREFIX: &str = "passkeys_";

cases! { qa_3_d1_runs_each_case_of_the_passkeys_suite, PASSKEYS_CASES;
    pky_4_create_passkey_then_find_and_list_give_the_same_passkey,
    sto_18_a_passkey_with_null_columns_reads_back_with_none,
    sto_13_a_counter_of_32_bits_reads_back_exactly,
    pky_4_a_credential_that_exists_gives_its_own_result_and_writes_nothing,
    pky_4_concurrent_creations_of_one_credential_write_one_passkey,
    pky_4_create_passkey_stops_at_the_maximum_count_of_the_user,
    pky_4_a_credential_that_exists_gives_credential_taken_also_at_the_maximum,
    pky_4_concurrent_creations_do_not_pass_the_maximum_count,
    sto_3_a_passkey_that_breaks_a_constraint_writes_nothing,
    pky_4_a_passkey_with_more_than_16_transports_writes_nothing,
    sto_13_a_name_or_a_transport_with_a_nul_character_is_a_constraint_error,
    sto_3_an_incorrect_value_comes_before_each_other_result,
    sto_19_create_passkey_refuses_a_deleted_and_an_unknown_user,
    pky_4_list_passkeys_gives_the_passkeys_of_the_user_from_the_first,
    pky_4_rename_passkey_changes_only_a_passkey_of_the_user,
    pky_4_delete_passkey_deletes_a_passkey_of_the_user_and_its_transports,
    pky_4_a_counter_that_goes_forward_is_stored,
    pky_4_two_counters_at_zero_are_accepted,
    pky_4_a_counter_that_goes_back_is_not_stored,
    pky_4_concurrent_uses_with_one_counter_give_one_acceptance,
    pky_4_record_passkey_use_of_an_unknown_passkey_gives_not_found,
    sto_19_no_function_gives_or_changes_a_passkey_of_a_deleted_user,
    sto_14_deleting_the_principal_deletes_the_passkeys_and_their_transports,
    sto_19_count_purge_counts_the_passkeys_and_their_transports,
    pky_9_find_registration_challenge_gives_the_challenge_of_its_digest,
    sto_19_find_registration_challenge_gives_no_challenge_of_a_deleted_user,
    pky_9_register_passkey_claims_the_challenge_and_writes_the_passkey,
    pky_9_register_passkey_with_a_challenge_that_is_not_open_writes_nothing,
    pky_9_a_registration_that_writes_no_passkey_does_not_claim_the_challenge,
    pky_9_register_passkey_gives_the_results_in_the_sequence_of_the_trait,
    pky_10_find_sign_in_challenge_gives_the_challenge_of_its_digest,
    pky_12_find_factor_challenge_gives_the_challenge_of_its_digest,
    sto_19_find_factor_challenge_gives_no_challenge_of_a_deleted_user,
    pky_13_find_sign_up_challenge_gives_the_challenge_of_its_digest,
    pky_13_sign_up_with_passkey_claims_the_two_challenges_and_writes_the_user,
    pky_13_a_sign_up_with_a_challenge_that_is_not_open_writes_nothing,
    pky_13_an_existing_address_or_credential_writes_nothing_and_claims_nothing,
    pky_13_sign_up_with_passkey_gives_the_results_in_the_sequence_of_the_trait,
    pky_13_concurrent_sign_ups_with_one_link_create_one_user,
    pky_13_a_password_claim_and_a_passkey_sign_up_with_one_link_use_it_one_time,
    pky_13_one_challenge_as_the_link_and_as_the_challenge_writes_nothing,
    pky_10_delete_passkey_if_other_keeps_the_last_ml_dsa_passkey,
    pky_10_concurrent_deletions_of_the_last_two_ml_dsa_passkeys_keep_one,
    pky_14_delete_passkey_if_any_other_keeps_the_last_passkey,
    pky_14_concurrent_deletions_of_the_last_two_passkeys_keep_one,
    pky_11_revoke_deletes_the_new_passkeys_and_the_sessions_and_ends_the_open_challenges,
    sto_19_revoke_changes_nothing_for_a_deleted_user,
    pky_10_a_use_that_keeps_the_counter_writes_the_time_and_the_flag,
}

fn passkey_id(n: u8) -> Check<PasskeyId> {
    PasskeyId::new(at(0)?, [n; 10]).map_err(text)
}

/// The passkey `n` of the user 1. Each passkey has the same credential identifier.
fn passkey(n: u8) -> Check<StoredPasskey> {
    Ok(StoredPasskey {
        id: passkey_id(n)?,
        user_id: user_id(1)?,
        credential_id: vec![1; 32],
        public_key: vec![2; 1952],
        algorithm: -49,
        sign_count: 7,
        user_verified_at_registration: true,
        backup_eligible: true,
        backed_up: false,
        aaguid: [3; 16],
        name: format!("Passkey {n}"),
        transports: BTreeSet::from(["internal".to_owned()]),
        created_at: at(0)?,
        last_used_at: None,
    })
}

/// Runs the operation of the request `n`.
pub(crate) async fn call(db: D1Database, operation: &str, number: &str) -> Check<String> {
    let store = D1Store::new(db);
    let n: u8 = number.parse().map_err(text)?;
    let found = match operation.trim_start_matches(PREFIX) {
        "create" => text(
            store
                .create_passkey(&passkey(n)?, DEFAULT_MAX_PASSKEYS)
                .await,
        ),
        "use" => {
            let used = store.record_passkey_use(passkey_id(50)?, 8, true, at(i64::from(n))?);
            text(used.await)
        }
        _ => return Err(format!("no operation {operation}")),
    };
    Ok(found)
}

pub(crate) async fn pky_4_one_of_the_creations_of_one_credential_at_the_same_time_writes_it(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    let found = race_of(&context, "passkeys_create", REQUESTS).await?;
    let created = text(Ok::<_, StoreError>(PasskeyCreated::Created));
    let taken = text(Ok::<_, StoreError>(PasskeyCreated::CredentialTaken));
    equal(&found, &one_of(&created, &taken))?;
    equal(
        &store.list_passkeys(user_id(1)?).await.map(|p| p.len()),
        &Ok(1),
    )?;
    equal(
        &count(&context.db, "pqauth_passkey_transports").await,
        &Ok(1),
    )
}

pub(crate) async fn pky_4_one_of_the_uses_with_one_counter_at_the_same_time_is_accepted(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    let written = passkey(50)?;
    let created = store.create_passkey(&written, DEFAULT_MAX_PASSKEYS).await;
    equal(&created, &Ok(PasskeyCreated::Created))?;
    let found = race_of(&context, "passkeys_use", REQUESTS).await?;
    let accepted = text(Ok::<_, StoreError>(PasskeyUse::Accepted));
    let clone = text(Ok::<_, StoreError>(PasskeyUse::PossibleClone));
    equal(&found, &one_of(&accepted, &clone))?;
    let found = store.find_passkey(&written.credential_id).await;
    equal(&found.map(|p| p.map(|p| p.sign_count)), &Ok(Some(8)))
}

/// Only a different program can write such a row (STO-3). The read gives the error of the row.
pub(crate) async fn sto_3_a_passkey_row_that_pqauth_cannot_read_gives_an_invalid_row(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    let sql = include_str!("../../../storage/sqlite/sql/passkeys/passkey_create.sql");
    // A UUID of the version 4. pqauth writes only the version 7.
    let values = [
        Value::Text("0193a5e2-7c3b-4d4e-8f1a-2b3c4d5e6f70".to_owned()),
        Value::Text(user_id(1)?.to_string()),
        Value::Blob(vec![1; 32]),
        Value::Blob(vec![2; 1952]),
        Value::Integer(-49),
        Value::Integer(0),
        Value::Integer(1),
        Value::Integer(0),
        Value::Integer(0),
        Value::Blob(vec![3; 16]),
        Value::Text("Corrupt".to_owned()),
        Value::Integer(at(0)?.unix_micros()),
        Value::Null,
    ];
    query(&context.db, sql, values).await?;
    equal(
        &store.find_passkey(&[1; 32]).await,
        &Err(StoreError::InvalidRow),
    )?;
    let listed = store.list_passkeys(user_id(1)?).await;
    equal(&listed, &Err(StoreError::InvalidRow))
}
