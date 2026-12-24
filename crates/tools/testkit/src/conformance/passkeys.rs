//! The cases of `PasskeyStore` (PKY-2, PKY-4, STO-11).

use std::collections::BTreeSet;

use pqauth_core::challenge::{Challenge, ChallengePurpose, ChallengeStore as _};
use pqauth_core::session::SessionStore as _;
use pqauth_core::store::StoreError;
use pqauth_core::user::{TableRows, UserStore as _};
use pqauth_passkeys::store::{
    DEFAULT_MAX_PASSKEYS, MAX_NAME_CHARS, MAX_TRANSPORT_CHARS, MAX_TRANSPORTS, PasskeyCreated,
    PasskeySignUp, PasskeyStore, PasskeyUse, Revoked, RevokedPasskey, StoredPasskey,
};
use pqauth_types::{PasskeyId, UserId};

use super::ConformanceStore;
use super::fixtures::{
    assert_same_challenge, at, challenge, challenge_id, digest, given_pending, given_session,
    given_user, password, read_challenge, user, user_id,
};
use super::join::join_all;

/// The name of each case that uses the passkeys feature (PKY-4, STO-2).
pub const PASSKEYS_CASES: &[&str] = &[
    "pky_4_create_passkey_then_find_and_list_give_the_same_passkey",
    "sto_18_a_passkey_with_null_columns_reads_back_with_none",
    "sto_13_a_counter_of_32_bits_reads_back_exactly",
    "pky_4_a_credential_that_exists_gives_its_own_result_and_writes_nothing",
    "pky_4_concurrent_creations_of_one_credential_write_one_passkey",
    "pky_4_create_passkey_stops_at_the_maximum_count_of_the_user",
    "pky_4_a_credential_that_exists_gives_credential_taken_also_at_the_maximum",
    "pky_4_concurrent_creations_do_not_pass_the_maximum_count",
    "sto_3_a_passkey_that_breaks_a_constraint_writes_nothing",
    "pky_4_a_passkey_with_more_than_16_transports_writes_nothing",
    "sto_13_a_name_or_a_transport_with_a_nul_character_is_a_constraint_error",
    "sto_3_an_incorrect_value_comes_before_each_other_result",
    "sto_19_create_passkey_refuses_a_deleted_and_an_unknown_user",
    "pky_4_list_passkeys_gives_the_passkeys_of_the_user_from_the_first",
    "pky_4_rename_passkey_changes_only_a_passkey_of_the_user",
    "pky_4_delete_passkey_deletes_a_passkey_of_the_user_and_its_transports",
    "pky_4_a_counter_that_goes_forward_is_stored",
    "pky_4_two_counters_at_zero_are_accepted",
    "pky_4_a_counter_that_goes_back_is_not_stored",
    "pky_4_concurrent_uses_with_one_counter_give_one_acceptance",
    "pky_4_record_passkey_use_of_an_unknown_passkey_gives_not_found",
    "sto_19_no_function_gives_or_changes_a_passkey_of_a_deleted_user",
    "sto_14_deleting_the_principal_deletes_the_passkeys_and_their_transports",
    "sto_19_count_purge_counts_the_passkeys_and_their_transports",
    "pky_9_find_registration_challenge_gives_the_challenge_of_its_digest",
    "sto_19_find_registration_challenge_gives_no_challenge_of_a_deleted_user",
    "pky_9_register_passkey_claims_the_challenge_and_writes_the_passkey",
    "pky_9_register_passkey_with_a_challenge_that_is_not_open_writes_nothing",
    "pky_9_a_registration_that_writes_no_passkey_does_not_claim_the_challenge",
    "pky_9_register_passkey_gives_the_results_in_the_sequence_of_the_trait",
    "pky_10_find_sign_in_challenge_gives_the_challenge_of_its_digest",
    "pky_10_delete_passkey_if_other_keeps_the_last_ml_dsa_passkey",
    "pky_10_concurrent_deletions_of_the_last_two_ml_dsa_passkeys_keep_one",
    "pky_14_delete_passkey_if_any_other_keeps_the_last_passkey",
    "pky_14_concurrent_deletions_of_the_last_two_passkeys_keep_one",
    "pky_11_revoke_deletes_the_new_passkeys_and_the_sessions_and_ends_the_open_challenges",
    "sto_19_revoke_changes_nothing_for_a_deleted_user",
    "pky_10_a_use_that_keeps_the_counter_writes_the_time_and_the_flag",
    "pky_12_find_factor_challenge_gives_the_challenge_of_its_digest",
    "sto_19_find_factor_challenge_gives_no_challenge_of_a_deleted_user",
    "pky_13_find_sign_up_challenge_gives_the_challenge_of_its_digest",
    "pky_13_sign_up_with_passkey_claims_the_two_challenges_and_writes_the_user",
    "pky_13_a_sign_up_with_a_challenge_that_is_not_open_writes_nothing",
    "pky_13_an_existing_address_or_credential_writes_nothing_and_claims_nothing",
    "pky_13_sign_up_with_passkey_gives_the_results_in_the_sequence_of_the_trait",
    "pky_13_concurrent_sign_ups_with_one_link_create_one_user",
    "pky_13_a_password_claim_and_a_passkey_sign_up_with_one_link_use_it_one_time",
    "pky_13_one_challenge_as_the_link_and_as_the_challenge_writes_nothing",
];

fn passkey_id(n: u8) -> PasskeyId {
    PasskeyId::new(at(0), [n; 10]).unwrap()
}

/// The passkey `n` of `user`, registered at `at(n)`, with each column and two transports.
fn passkey(n: u8, user: UserId) -> StoredPasskey {
    StoredPasskey {
        id: passkey_id(n),
        user_id: user,
        credential_id: vec![n; 32],
        public_key: vec![n; 1952],
        algorithm: -49,
        sign_count: 7,
        user_verified_at_registration: true,
        backup_eligible: true,
        backed_up: false,
        aaguid: [n; 16],
        name: format!("Passkey {n} é"),
        transports: BTreeSet::from(["internal".to_owned(), "x-new-transport".to_owned()]),
        created_at: at(i64::from(n)),
        last_used_at: Some(at(100)),
    }
}

/// Writes `passkey`.
async fn given_passkey<S: PasskeyStore>(store: &S, passkey: &StoredPasskey) {
    assert_eq!(
        store.create_passkey(passkey, DEFAULT_MAX_PASSKEYS).await,
        Ok(PasskeyCreated::Created)
    );
}

/// PKY-4, STO-15: the find and the list give the passkey that the caller wrote, with each
/// column and its transports.
pub async fn pky_4_create_passkey_then_find_and_list_give_the_same_passkey<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let written = passkey(1, ada.id);
    given_passkey(store, &written).await;
    let found = store.find_passkey(&written.credential_id).await;
    assert_eq!(found, Ok(Some(written.clone())));
    assert_eq!(store.list_passkeys(ada.id).await, Ok(vec![written]));
    assert_eq!(store.find_passkey(&[9; 32]).await, Ok(None));
}

/// STO-18: a passkey with no transports, no last use and the flags at zero reads back with
/// `None` and with no transports.
pub async fn sto_18_a_passkey_with_null_columns_reads_back_with_none<S: ConformanceStore>(case: S)
where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let written = StoredPasskey {
        user_verified_at_registration: false,
        backup_eligible: false,
        transports: BTreeSet::new(),
        last_used_at: None,
        sign_count: 0,
        ..passkey(1, ada.id)
    };
    given_passkey(store, &written).await;
    let found = store.find_passkey(&written.credential_id).await;
    assert_eq!(found, Ok(Some(written.clone())));
    assert_eq!(store.list_passkeys(ada.id).await, Ok(vec![written]));
}

/// STO-13: a signature counter has 32 bits. The largest counter reads back with no change.
pub async fn sto_13_a_counter_of_32_bits_reads_back_exactly<S: ConformanceStore>(case: S)
where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let written = StoredPasskey {
        sign_count: u32::MAX - 1,
        ..passkey(1, ada.id)
    };
    given_passkey(store, &written).await;
    let used = store
        .record_passkey_use(written.id, u32::MAX, true, at(200))
        .await;
    assert_eq!(used, Ok(PasskeyUse::Accepted));
    let found = store.find_passkey(&written.credential_id).await.unwrap();
    assert_eq!(found.map(|found| found.sign_count), Some(u32::MAX));
}

/// PKY-4: a credential identifier is unique in the table. A second passkey with the same
/// credential gets its own result, also for a different user, and the store writes nothing.
pub async fn pky_4_a_credential_that_exists_gives_its_own_result_and_writes_nothing<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let first = passkey(1, ada.id);
    given_passkey(store, &first).await;
    for user in [ada.id, bob.id] {
        let second = StoredPasskey {
            credential_id: first.credential_id.clone(),
            ..passkey(2, user)
        };
        let created = store.create_passkey(&second, DEFAULT_MAX_PASSKEYS).await;
        assert_eq!(created, Ok(PasskeyCreated::CredentialTaken));
    }
    assert_eq!(store.list_passkeys(ada.id).await, Ok(vec![first]));
    assert_eq!(store.list_passkeys(bob.id).await, Ok(Vec::new()));
    // The identifier of the refused passkey is free, thus the store wrote no row.
    given_passkey(store, &passkey(2, bob.id)).await;
}

/// PKY-4, STO-3: of creations of one credential at the same time, one writes the passkey.
pub async fn pky_4_concurrent_creations_of_one_credential_write_one_passkey<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let passkeys: Vec<StoredPasskey> = (1..=6)
        .map(|n| StoredPasskey {
            credential_id: vec![1; 32],
            ..passkey(n, ada.id)
        })
        .collect();
    let calls = passkeys
        .iter()
        .map(|passkey| store.create_passkey(passkey, DEFAULT_MAX_PASSKEYS));
    let results = join_all(calls.collect()).await;
    let created = results
        .iter()
        .filter(|r| **r == Ok(PasskeyCreated::Created));
    assert_eq!(created.count(), 1, "{results:?}");
    let taken = results
        .iter()
        .filter(|r| **r == Ok(PasskeyCreated::CredentialTaken));
    assert_eq!(taken.count(), 5, "{results:?}");
    assert_eq!(store.list_passkeys(ada.id).await.unwrap().len(), 1);
}

/// PKY-4: a user can have a maximum count of passkeys. At the maximum, the store writes nothing.
/// Each user has its own count, and a deletion makes a place free.
pub async fn pky_4_create_passkey_stops_at_the_maximum_count_of_the_user<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let create = async |n, user| store.create_passkey(&passkey(n, user), 2).await;
    assert_eq!(create(1, ada.id).await, Ok(PasskeyCreated::Created));
    assert_eq!(create(2, ada.id).await, Ok(PasskeyCreated::Created));
    assert_eq!(create(3, ada.id).await, Ok(PasskeyCreated::LimitReached));
    assert_eq!(store.find_passkey(&[3; 32]).await, Ok(None));
    assert_eq!(store.list_passkeys(ada.id).await.unwrap().len(), 2);
    // The user bob has its own count.
    assert_eq!(create(4, bob.id).await, Ok(PasskeyCreated::Created));
    assert_eq!(create(5, bob.id).await, Ok(PasskeyCreated::Created));
    let deleted = store.delete_passkey(ada.id, passkey_id(1)).await;
    assert_eq!(deleted, Ok(true));
    // The identifier, the credential and the transports of the refused passkey are free.
    assert_eq!(create(3, ada.id).await, Ok(PasskeyCreated::Created));
    assert_eq!(create(6, ada.id).await, Ok(PasskeyCreated::LimitReached));
}

/// PKY-4: a credential that exists gives its own result, also when the user is at the maximum.
/// Thus a repeated registration does not look like a full account.
pub async fn pky_4_a_credential_that_exists_gives_credential_taken_also_at_the_maximum<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let first = passkey(1, ada.id);
    assert_eq!(
        store.create_passkey(&first, 1).await,
        Ok(PasskeyCreated::Created)
    );
    for (user, max) in [(ada.id, 1), (bob.id, 0)] {
        let again = StoredPasskey {
            credential_id: first.credential_id.clone(),
            ..passkey(2, user)
        };
        let created = store.create_passkey(&again, max).await;
        assert_eq!(created, Ok(PasskeyCreated::CredentialTaken), "{max}");
    }
    assert_eq!(store.list_passkeys(ada.id).await, Ok(vec![first]));
    assert_eq!(store.list_passkeys(bob.id).await, Ok(Vec::new()));
}

/// PKY-4, STO-3: creations at the same time do not pass the maximum count.
pub async fn pky_4_concurrent_creations_do_not_pass_the_maximum_count<S: ConformanceStore>(case: S)
where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let passkeys: Vec<StoredPasskey> = (1..=8).map(|n| passkey(n, ada.id)).collect();
    let calls = passkeys
        .iter()
        .map(|passkey| store.create_passkey(passkey, 3));
    let results = join_all(calls.collect()).await;
    let created = results
        .iter()
        .filter(|r| **r == Ok(PasskeyCreated::Created));
    assert_eq!(created.count(), 3, "{results:?}");
    let refused = results
        .iter()
        .filter(|r| **r == Ok(PasskeyCreated::LimitReached));
    assert_eq!(refused.count(), 5, "{results:?}");
    assert_eq!(store.list_passkeys(ada.id).await.unwrap().len(), 3);
}

/// STO-3: a passkey with a duplicate identifier, or with a value that does not fit its
/// column, gives a constraint error. The store writes no row of the batch, also no transport.
pub async fn sto_3_a_passkey_that_breaks_a_constraint_writes_nothing<S: ConformanceStore>(case: S)
where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let first = passkey(1, ada.id);
    given_passkey(store, &first).await;
    let duplicate = StoredPasskey {
        id: first.id,
        ..passkey(2, ada.id)
    };
    let mut long_transport = passkey(3, ada.id);
    long_transport
        .transports
        .insert("t".repeat(MAX_TRANSPORT_CHARS + 1));
    let refused = [
        duplicate,
        StoredPasskey {
            name: "n".repeat(MAX_NAME_CHARS + 1),
            ..passkey(4, ada.id)
        },
        StoredPasskey {
            algorithm: -257,
            ..passkey(5, ada.id)
        },
        StoredPasskey {
            credential_id: vec![6; 15],
            ..passkey(6, ada.id)
        },
        long_transport,
    ];
    for passkey in &refused {
        let created = store.create_passkey(passkey, DEFAULT_MAX_PASSKEYS).await;
        assert_eq!(created, Err(StoreError::Constraint), "{passkey:?}");
    }
    assert_eq!(store.list_passkeys(ada.id).await, Ok(vec![first]));
    // The credential of the passkey with the long transport is free.
    given_passkey(store, &passkey(3, ada.id)).await;
}

/// PKY-4: a passkey has a maximum of 16 transports. The store refuses more and writes nothing.
pub async fn pky_4_a_passkey_with_more_than_16_transports_writes_nothing<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let transports = |count: usize| (0..count).map(|n| format!("t{n}")).collect();
    let more = StoredPasskey {
        transports: transports(MAX_TRANSPORTS + 1),
        ..passkey(1, ada.id)
    };
    let created = store.create_passkey(&more, DEFAULT_MAX_PASSKEYS).await;
    assert_eq!(created, Err(StoreError::Constraint));
    assert_eq!(store.list_passkeys(ada.id).await, Ok(Vec::new()));
    let most = StoredPasskey {
        transports: transports(MAX_TRANSPORTS),
        ..passkey(1, ada.id)
    };
    given_passkey(store, &most).await;
    assert_eq!(store.list_passkeys(ada.id).await, Ok(vec![most]));
}

/// STO-13: a name or a transport with a NUL character does not fit its column, also when its
/// part before the NUL fits. Each store gives the same constraint error and writes nothing.
pub async fn sto_13_a_name_or_a_transport_with_a_nul_character_is_a_constraint_error<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let written = passkey(1, ada.id);
    given_passkey(store, &written).await;
    let long = format!("a\0{}", "n".repeat(MAX_NAME_CHARS));
    for name in ["a\0b", long.as_str()] {
        let refused = StoredPasskey {
            name: name.to_owned(),
            ..passkey(2, ada.id)
        };
        let created = store.create_passkey(&refused, DEFAULT_MAX_PASSKEYS).await;
        assert_eq!(created, Err(StoreError::Constraint), "{name:?}");
        let renamed = store.rename_passkey(ada.id, written.id, name).await;
        assert_eq!(renamed, Err(StoreError::Constraint), "{name:?}");
    }
    let transport = StoredPasskey {
        transports: BTreeSet::from(["usb\0".to_owned()]),
        ..passkey(2, ada.id)
    };
    let created = store.create_passkey(&transport, DEFAULT_MAX_PASSKEYS).await;
    assert_eq!(created, Err(StoreError::Constraint));
    assert_eq!(store.list_passkeys(ada.id).await, Ok(vec![written]));
}

/// STO-3, STO-13: a value that does not fit its column gives a constraint error before each
/// other result: a deleted or unknown user, a credential that exists, the maximum count and a
/// passkey of a different user. The store writes nothing.
pub async fn sto_3_an_incorrect_value_comes_before_each_other_result<S: ConformanceStore>(case: S)
where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let written = passkey(1, ada.id);
    given_passkey(store, &written).await;
    let taken = StoredPasskey {
        credential_id: written.credential_id.clone(),
        transports: BTreeSet::from([String::new()]),
        ..passkey(2, ada.id)
    };
    let created = store.create_passkey(&taken, DEFAULT_MAX_PASSKEYS).await;
    assert_eq!(created, Err(StoreError::Constraint));
    let at_the_maximum = StoredPasskey {
        name: String::new(),
        ..passkey(3, ada.id)
    };
    let created = store.create_passkey(&at_the_maximum, 1).await;
    assert_eq!(created, Err(StoreError::Constraint));
    let of_unknown = StoredPasskey {
        name: String::new(),
        ..passkey(4, user_id(9))
    };
    let created = store
        .create_passkey(&of_unknown, DEFAULT_MAX_PASSKEYS)
        .await;
    assert_eq!(created, Err(StoreError::Constraint));
    let renamed = store.rename_passkey(bob.id, written.id, "").await;
    assert_eq!(renamed, Err(StoreError::Constraint));
    let renamed = store.rename_passkey(ada.id, passkey_id(9), "").await;
    assert_eq!(renamed, Err(StoreError::Constraint));
    case.mark_user_deleted(ada.id, at(1)).await;
    let of_deleted = StoredPasskey {
        name: String::new(),
        ..passkey(5, ada.id)
    };
    let created = store
        .create_passkey(&of_deleted, DEFAULT_MAX_PASSKEYS)
        .await;
    assert_eq!(created, Err(StoreError::Constraint));
    let renamed = store.rename_passkey(ada.id, written.id, "").await;
    assert_eq!(renamed, Err(StoreError::Constraint));
    assert_eq!(store.restore_user(ada.id).await, Ok(true));
    assert_eq!(store.list_passkeys(ada.id).await, Ok(vec![written]));
}

/// STO-19: a deleted user and an unknown user get no passkey.
pub async fn sto_19_create_passkey_refuses_a_deleted_and_an_unknown_user<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    case.mark_user_deleted(ada.id, at(1)).await;
    let of_deleted = store
        .create_passkey(&passkey(1, ada.id), DEFAULT_MAX_PASSKEYS)
        .await;
    assert_eq!(of_deleted, Err(StoreError::Deleted));
    let of_unknown = store
        .create_passkey(&passkey(2, user_id(9)), DEFAULT_MAX_PASSKEYS)
        .await;
    assert_eq!(of_unknown, Err(StoreError::Deleted));
    assert_eq!(store.restore_user(ada.id).await, Ok(true));
    assert_eq!(store.list_passkeys(ada.id).await, Ok(Vec::new()));
}

/// PKY-4, STO-15: the list has only the passkeys of the user. The first registered passkey is
/// first.
pub async fn pky_4_list_passkeys_gives_the_passkeys_of_the_user_from_the_first<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let later = passkey(3, ada.id);
    let first = StoredPasskey {
        transports: BTreeSet::new(),
        ..passkey(1, ada.id)
    };
    given_passkey(store, &later).await;
    given_passkey(store, &passkey(2, bob.id)).await;
    given_passkey(store, &first).await;
    assert_eq!(store.list_passkeys(ada.id).await, Ok(vec![first, later]));
    assert_eq!(store.list_passkeys(user_id(9)).await, Ok(Vec::new()));
}

/// PKY-4: the user changes the name of its own passkey. A passkey of a different user stays,
/// and a name that does not fit the column is a constraint error.
pub async fn pky_4_rename_passkey_changes_only_a_passkey_of_the_user<S: ConformanceStore>(case: S)
where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let written = passkey(1, ada.id);
    given_passkey(store, &written).await;
    let renamed = store.rename_passkey(ada.id, written.id, "Phone ü").await;
    assert_eq!(renamed, Ok(true));
    let of_bob = store.rename_passkey(bob.id, written.id, "Bob").await;
    assert_eq!(of_bob, Ok(false));
    let unknown = store.rename_passkey(ada.id, passkey_id(9), "None").await;
    assert_eq!(unknown, Ok(false));
    let long = "n".repeat(MAX_NAME_CHARS + 1);
    let refused = store.rename_passkey(ada.id, written.id, &long).await;
    assert_eq!(refused, Err(StoreError::Constraint));
    let refused = store.rename_passkey(ada.id, written.id, "").await;
    assert_eq!(refused, Err(StoreError::Constraint));
    let expected = StoredPasskey {
        name: "Phone ü".to_owned(),
        ..written
    };
    assert_eq!(store.list_passkeys(ada.id).await, Ok(vec![expected]));
}

/// PKY-4, STO-14: the delete removes a passkey of the user and its transports, one time. A
/// passkey of a different user stays.
pub async fn pky_4_delete_passkey_deletes_a_passkey_of_the_user_and_its_transports<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let written = passkey(1, ada.id);
    given_passkey(store, &written).await;
    assert_eq!(store.delete_passkey(bob.id, written.id).await, Ok(false));
    assert_eq!(store.delete_passkey(ada.id, written.id).await, Ok(true));
    assert_eq!(store.delete_passkey(ada.id, written.id).await, Ok(false));
    assert_eq!(store.find_passkey(&written.credential_id).await, Ok(None));
    assert_eq!(store.list_passkeys(ada.id).await, Ok(Vec::new()));
    // The identifier, the credential and the transport rows are free.
    given_passkey(store, &written).await;
}

/// PKY-4: a counter that goes forward is stored with the backed-up flag and the time of the use.
pub async fn pky_4_a_counter_that_goes_forward_is_stored<S: ConformanceStore>(case: S)
where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let written = passkey(1, ada.id);
    given_passkey(store, &written).await;
    let used = store.record_passkey_use(written.id, 8, true, at(200)).await;
    assert_eq!(used, Ok(PasskeyUse::Accepted));
    let expected = StoredPasskey {
        sign_count: 8,
        backed_up: true,
        last_used_at: Some(at(200)),
        ..written
    };
    let found = store.find_passkey(&expected.credential_id).await;
    assert_eq!(found, Ok(Some(expected)));
}

/// PKY-4: a passkey with no counter keeps the counter at zero. Each use is accepted.
pub async fn pky_4_two_counters_at_zero_are_accepted<S: ConformanceStore>(case: S)
where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let written = StoredPasskey {
        sign_count: 0,
        ..passkey(1, ada.id)
    };
    given_passkey(store, &written).await;
    for (seconds, backed_up) in [(200, true), (300, false)] {
        let used = store
            .record_passkey_use(written.id, 0, backed_up, at(seconds))
            .await;
        assert_eq!(used, Ok(PasskeyUse::Accepted));
        let expected = StoredPasskey {
            backed_up,
            last_used_at: Some(at(seconds)),
            ..written.clone()
        };
        let found = store.find_passkey(&written.credential_id).await;
        assert_eq!(found, Ok(Some(expected)));
    }
}

/// PKY-4: a counter that stays or goes back can show a clone. The store changes nothing.
pub async fn pky_4_a_counter_that_goes_back_is_not_stored<S: ConformanceStore>(case: S)
where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let written = passkey(1, ada.id);
    given_passkey(store, &written).await;
    for count in [7, 6, 0] {
        let used = store.record_passkey_use(written.id, count, true, at(200));
        assert_eq!(used.await, Ok(PasskeyUse::PossibleClone), "{count}");
    }
    let found = store.find_passkey(&written.credential_id).await;
    assert_eq!(found, Ok(Some(written)));
}

/// PKY-4, STO-3: of uses with the same counter at the same time, the store accepts one.
pub async fn pky_4_concurrent_uses_with_one_counter_give_one_acceptance<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let written = passkey(1, ada.id);
    given_passkey(store, &written).await;
    let calls = (0..6).map(|n| store.record_passkey_use(written.id, 8, true, at(200 + n)));
    let results = join_all(calls.collect()).await;
    let accepted = results.iter().filter(|r| **r == Ok(PasskeyUse::Accepted));
    assert_eq!(accepted.count(), 1, "{results:?}");
    let clones = results
        .iter()
        .filter(|r| **r == Ok(PasskeyUse::PossibleClone));
    assert_eq!(clones.count(), 5, "{results:?}");
    let found = store.find_passkey(&written.credential_id).await.unwrap();
    assert_eq!(found.map(|found| found.sign_count), Some(8));
}

/// PKY-4: a use of a passkey that does not exist gives its own result.
pub async fn pky_4_record_passkey_use_of_an_unknown_passkey_gives_not_found<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let used = store.record_passkey_use(passkey_id(9), 1, false, at(200));
    assert_eq!(used.await, Ok(PasskeyUse::NotFound));
}

/// STO-19: the passkey of a deleted user does not operate. A restore brings it back with no
/// change.
pub async fn sto_19_no_function_gives_or_changes_a_passkey_of_a_deleted_user<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let written = passkey(1, ada.id);
    given_passkey(store, &written).await;
    assert_eq!(store.delete_user(ada.id, at(5)).await, Ok(true));

    assert_eq!(store.find_passkey(&written.credential_id).await, Ok(None));
    assert_eq!(store.list_passkeys(ada.id).await, Ok(Vec::new()));
    let renamed = store.rename_passkey(ada.id, written.id, "New").await;
    assert_eq!(renamed, Ok(false));
    let used = store.record_passkey_use(written.id, 8, true, at(6)).await;
    assert_eq!(used, Ok(PasskeyUse::NotFound));
    assert_eq!(store.delete_passkey(ada.id, written.id).await, Ok(false));
    // The credential is still taken.
    let again = StoredPasskey {
        credential_id: written.credential_id.clone(),
        ..passkey(2, user_id(2))
    };
    given_user(store, 2).await;
    let created = store.create_passkey(&again, DEFAULT_MAX_PASSKEYS).await;
    assert_eq!(created, Ok(PasskeyCreated::CredentialTaken));

    assert_eq!(store.restore_user(ada.id).await, Ok(true));
    assert_eq!(store.list_passkeys(ada.id).await, Ok(vec![written]));
}

/// STO-14: the purge of the user deletes its passkeys and their transports. The passkey of a
/// different user stays.
pub async fn sto_14_deleting_the_principal_deletes_the_passkeys_and_their_transports<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let of_ada = passkey(1, ada.id);
    let of_bob = passkey(2, bob.id);
    given_passkey(store, &of_ada).await;
    given_passkey(store, &of_bob).await;
    case.delete_principal(ada.id.into()).await;
    assert_eq!(store.find_passkey(&of_ada.credential_id).await, Ok(None));
    assert_eq!(store.list_passkeys(bob.id).await, Ok(vec![of_bob]));
    // The identifier, the credential and the transport rows are free.
    let carol = given_user(store, 3).await;
    given_passkey(store, &passkey(1, carol.id)).await;
}

/// STO-19: the plan of a purge counts the passkeys of the user and their transports.
pub async fn sto_19_count_purge_counts_the_passkeys_and_their_transports<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    given_passkey(store, &passkey(1, ada.id)).await;
    let no_transport = StoredPasskey {
        transports: BTreeSet::new(),
        ..passkey(2, ada.id)
    };
    given_passkey(store, &no_transport).await;
    given_passkey(store, &passkey(3, bob.id)).await;
    case.mark_user_deleted(ada.id, at(1)).await;
    let plan = store.count_purge(ada.id).await.unwrap().unwrap();
    for (table, rows) in [("pqauth_passkeys", 2), ("pqauth_passkey_transports", 2)] {
        assert!(plan.contains(&TableRows { table, rows }), "{plan:?}");
    }
}

/// The open registration challenge `n` of `user` (PKY-9).
fn registration(n: u8, user: UserId) -> Challenge {
    Challenge {
        purpose: ChallengePurpose::PasskeyRegistration,
        max_attempts: 1,
        ..challenge(n, Some(user))
    }
}

/// PKY-9: the find gives the registration challenge of the digest, also after a claim. A
/// challenge with a different purpose or a different digest is not found.
pub async fn pky_9_find_registration_challenge_gives_the_challenge_of_its_digest<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let written = registration(1, ada.id);
    store.replace_challenge(&written).await.unwrap();
    let step_up = Challenge {
        purpose: ChallengePurpose::StepUp,
        ..challenge(2, Some(ada.id))
    };
    store.create_challenge(&step_up).await.unwrap();

    let found = store.find_registration_challenge(&digest(1)).await.unwrap();
    assert_same_challenge(&found.unwrap(), &written);
    let other = store.find_registration_challenge(&digest(2)).await.unwrap();
    assert!(other.is_none());
    let unknown = store.find_registration_challenge(&digest(3)).await.unwrap();
    assert!(unknown.is_none());

    assert_eq!(store.claim_challenge(written.id, at(5)).await, Ok(true));
    let found = store.find_registration_challenge(&digest(1)).await.unwrap();
    let claimed = Challenge {
        consumed_at: Some(at(5)),
        ..written
    };
    assert_same_challenge(&found.unwrap(), &claimed);
}

/// STO-19: the registration challenge of a deleted user is not found.
pub async fn sto_19_find_registration_challenge_gives_no_challenge_of_a_deleted_user<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    store
        .replace_challenge(&registration(1, ada.id))
        .await
        .unwrap();
    case.mark_user_deleted(ada.id, at(1)).await;
    let found = store.find_registration_challenge(&digest(1)).await;
    assert!(matches!(found, Ok(None)), "{found:?}");
}

/// Gives the time of the claim of the registration challenge `n`, if a claim exists.
async fn claimed_at<S: PasskeyStore>(store: &S, n: u8) -> Option<pqauth_types::Timestamp> {
    let found = store.find_registration_challenge(&digest(n)).await.unwrap();
    found.unwrap().consumed_at
}

/// PKY-9: one batch claims the registration challenge and writes the passkey. A second
/// registration with the same challenge writes nothing.
pub async fn pky_9_register_passkey_claims_the_challenge_and_writes_the_passkey<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let open = registration(1, ada.id);
    store.replace_challenge(&open).await.unwrap();
    let written = passkey(1, ada.id);
    let created = store.register_passkey(&written, DEFAULT_MAX_PASSKEYS, open.id, at(5));
    assert_eq!(created.await, Ok(PasskeyCreated::Created));
    assert_eq!(store.list_passkeys(ada.id).await, Ok(vec![written.clone()]));
    assert_eq!(claimed_at(store, 1).await, Some(at(5)));

    let again = passkey(2, ada.id);
    let created = store.register_passkey(&again, DEFAULT_MAX_PASSKEYS, open.id, at(6));
    assert_eq!(created.await, Ok(PasskeyCreated::ChallengeNotClaimed));
    assert_eq!(store.list_passkeys(ada.id).await, Ok(vec![written]));
    assert_eq!(claimed_at(store, 1).await, Some(at(5)));
}

/// PKY-9, SES-11: a challenge that is claimed, denied, expired or unknown gives its own result,
/// and the batch writes no passkey.
pub async fn pky_9_register_passkey_with_a_challenge_that_is_not_open_writes_nothing<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let claimed = registration(1, ada.id);
    store.replace_challenge(&claimed).await.unwrap();
    assert_eq!(store.claim_challenge(claimed.id, at(5)).await, Ok(true));
    let bob = given_user(store, 2).await;
    let denied = registration(2, bob.id);
    store.replace_challenge(&denied).await.unwrap();
    store.deny_sign_ins(bob.id, at(5)).await.unwrap();
    let carol = given_user(store, 3).await;
    let expired = registration(3, carol.id);
    store.replace_challenge(&expired).await.unwrap();
    let dave = given_user(store, 4).await;
    let cases = [
        (ada.id, claimed.id, at(6)),
        (bob.id, denied.id, at(6)),
        // The challenge expires at the time of the write (PKY-9).
        (carol.id, expired.id, expired.expires_at),
        (dave.id, challenge_id(9), at(6)),
    ];
    for (n, (user, challenge, now)) in (1..).zip(cases) {
        let written = passkey(n, user);
        let created = store.register_passkey(&written, DEFAULT_MAX_PASSKEYS, challenge, now);
        assert_eq!(
            created.await,
            Ok(PasskeyCreated::ChallengeNotClaimed),
            "{n}"
        );
        assert_eq!(store.list_passkeys(user).await, Ok(Vec::new()), "{n}");
        let found = store.find_passkey(&written.credential_id).await;
        assert_eq!(found, Ok(None), "{n}");
    }
    assert_eq!(claimed_at(store, 3).await, None);
}

/// PKY-9: a batch that does not write the passkey also does not claim the challenge. Thus the
/// challenge stays open for a correct response.
pub async fn pky_9_a_registration_that_writes_no_passkey_does_not_claim_the_challenge<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let first = passkey(1, ada.id);
    given_passkey(store, &first).await;
    let open = registration(2, ada.id);
    store.replace_challenge(&open).await.unwrap();

    let taken = StoredPasskey {
        credential_id: first.credential_id.clone(),
        ..passkey(2, ada.id)
    };
    let created = store.register_passkey(&taken, DEFAULT_MAX_PASSKEYS, open.id, at(5));
    assert_eq!(created.await, Ok(PasskeyCreated::CredentialTaken));
    assert_eq!(claimed_at(store, 2).await, None);

    let second = passkey(2, ada.id);
    let created = store.register_passkey(&second, 1, open.id, at(5));
    assert_eq!(created.await, Ok(PasskeyCreated::LimitReached));
    assert_eq!(claimed_at(store, 2).await, None);

    let incorrect = StoredPasskey {
        algorithm: -257,
        ..passkey(2, ada.id)
    };
    let created = store.register_passkey(&incorrect, DEFAULT_MAX_PASSKEYS, open.id, at(5));
    assert_eq!(created.await, Err(StoreError::Constraint));
    assert_eq!(claimed_at(store, 2).await, None);

    let of_unknown = passkey(2, user_id(9));
    let created = store.register_passkey(&of_unknown, DEFAULT_MAX_PASSKEYS, open.id, at(5));
    assert_eq!(created.await, Err(StoreError::Deleted));
    assert_eq!(claimed_at(store, 2).await, None);

    assert_eq!(store.list_passkeys(ada.id).await, Ok(vec![first.clone()]));
    let created = store.register_passkey(&second, DEFAULT_MAX_PASSKEYS, open.id, at(6));
    assert_eq!(created.await, Ok(PasskeyCreated::Created));
    assert_eq!(claimed_at(store, 2).await, Some(at(6)));
    assert_eq!(store.list_passkeys(ada.id).await, Ok(vec![first, second]));
}

/// PKY-9, STO-13: the results come in the sequence of the trait. An incorrect value, then a
/// deleted user, then a challenge that is not open, then the credential and the maximum.
pub async fn pky_9_register_passkey_gives_the_results_in_the_sequence_of_the_trait<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let first = passkey(1, ada.id);
    given_passkey(store, &first).await;
    let unknown = challenge_id(9);

    let incorrect = StoredPasskey {
        algorithm: -257,
        ..passkey(2, user_id(9))
    };
    let created = store.register_passkey(&incorrect, 1, unknown, at(5));
    assert_eq!(created.await, Err(StoreError::Constraint));

    let of_unknown = passkey(2, user_id(9));
    let created = store.register_passkey(&of_unknown, 1, unknown, at(5));
    assert_eq!(created.await, Err(StoreError::Deleted));

    // The credential is taken and the user is at the maximum.
    let taken = StoredPasskey {
        credential_id: first.credential_id.clone(),
        ..passkey(2, ada.id)
    };
    let created = store.register_passkey(&taken, 1, unknown, at(5));
    assert_eq!(created.await, Ok(PasskeyCreated::ChallengeNotClaimed));
    assert_eq!(store.list_passkeys(ada.id).await, Ok(vec![first]));
}

/// The open sign-in challenge `n` of a passkey (PKY-10). It has no user.
fn sign_in(n: u8) -> Challenge {
    Challenge {
        purpose: ChallengePurpose::PasskeySignIn,
        max_attempts: 1,
        ..challenge(n, None)
    }
}

/// PKY-10: the find gives the sign-in challenge of the digest, also after a claim. A challenge
/// with a different purpose or a different digest is not found.
pub async fn pky_10_find_sign_in_challenge_gives_the_challenge_of_its_digest<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let written = sign_in(1);
    store.create_challenge(&written).await.unwrap();
    store
        .replace_challenge(&registration(2, ada.id))
        .await
        .unwrap();

    let found = store.find_sign_in_challenge(&digest(1)).await.unwrap();
    assert_same_challenge(&found.unwrap(), &written);
    let other = store.find_sign_in_challenge(&digest(2)).await.unwrap();
    assert!(other.is_none());
    let unknown = store.find_sign_in_challenge(&digest(3)).await.unwrap();
    assert!(unknown.is_none());

    assert_eq!(store.claim_challenge(written.id, at(5)).await, Ok(true));
    assert_eq!(store.claim_challenge(written.id, at(5)).await, Ok(false));
    let found = store.find_sign_in_challenge(&digest(1)).await.unwrap();
    let claimed = Challenge {
        consumed_at: Some(at(5)),
        ..written
    };
    assert_same_challenge(&found.unwrap(), &claimed);
}

/// The open sign-up challenge `n` of a passkey (PKY-13). It has no user.
fn sign_up(n: u8) -> Challenge {
    Challenge {
        purpose: ChallengePurpose::PasskeySignUp,
        max_attempts: 1,
        ..challenge(n, None)
    }
}

/// PKY-13: the find gives the sign-up challenge of the digest, also after a claim. A challenge
/// with a different purpose or a different digest is not found.
pub async fn pky_13_find_sign_up_challenge_gives_the_challenge_of_its_digest<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let written = sign_up(1);
    store.create_challenge(&written).await.unwrap();
    store.create_challenge(&sign_in(2)).await.unwrap();
    store
        .replace_challenge(&registration(3, ada.id))
        .await
        .unwrap();

    let found = store.find_sign_up_challenge(&digest(1)).await.unwrap();
    assert_same_challenge(&found.unwrap(), &written);
    for other in [2, 3, 4] {
        let found = store.find_sign_up_challenge(&digest(other)).await.unwrap();
        assert!(found.is_none(), "{other}");
    }
    let found = store.find_sign_in_challenge(&digest(1)).await.unwrap();
    assert!(found.is_none());

    assert_eq!(store.claim_challenge(written.id, at(5)).await, Ok(true));
    let found = store.find_sign_up_challenge(&digest(1)).await.unwrap();
    let claimed = Challenge {
        consumed_at: Some(at(5)),
        ..written
    };
    assert_same_challenge(&found.unwrap(), &claimed);
}

/// Gives the challenge `n` of `user` with the purpose `purpose`.
fn factor(n: u8, user: UserId, purpose: ChallengePurpose) -> Challenge {
    Challenge {
        purpose,
        max_attempts: 5,
        ..challenge(n, Some(user))
    }
}

/// PKY-12: the find gives the challenge of a second factor or of a step-up of the digest, also
/// after a claim. A challenge with a different purpose or a different digest is not found.
pub async fn pky_12_find_factor_challenge_gives_the_challenge_of_its_digest<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let second = factor(1, ada.id, ChallengePurpose::PasskeySecondFactor);
    let step_up = factor(2, ada.id, ChallengePurpose::PasskeyStepUp);
    store.replace_challenge(&second).await.unwrap();
    store.replace_challenge(&step_up).await.unwrap();
    store.create_challenge(&sign_in(3)).await.unwrap();
    store
        .replace_challenge(&registration(4, ada.id))
        .await
        .unwrap();

    let found = store.find_factor_challenge(&digest(1)).await.unwrap();
    assert_same_challenge(&found.unwrap(), &second);
    let found = store.find_factor_challenge(&digest(2)).await.unwrap();
    assert_same_challenge(&found.unwrap(), &step_up);
    for other in [3, 4, 5] {
        let found = store.find_factor_challenge(&digest(other)).await.unwrap();
        assert!(found.is_none(), "{other}");
    }

    assert_eq!(store.claim_challenge(second.id, at(5)).await, Ok(true));
    let found = store.find_factor_challenge(&digest(1)).await.unwrap();
    let claimed = Challenge {
        consumed_at: Some(at(5)),
        ..second
    };
    assert_same_challenge(&found.unwrap(), &claimed);
}

/// STO-19: the challenge of a second factor or of a step-up of a deleted user is not found.
pub async fn sto_19_find_factor_challenge_gives_no_challenge_of_a_deleted_user<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let second = factor(1, ada.id, ChallengePurpose::PasskeySecondFactor);
    store.replace_challenge(&second).await.unwrap();
    case.mark_user_deleted(ada.id, at(1)).await;
    let found = store.find_factor_challenge(&digest(1)).await;
    assert!(matches!(found, Ok(None)), "{found:?}");
}

/// PKY-10: the delete keeps the last ML-DSA passkey of the user. A passkey with a classical
/// algorithm is not a sign-in method. A passkey of a different user and of a deleted user
/// stays.
pub async fn pky_10_delete_passkey_if_other_keeps_the_last_ml_dsa_passkey<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let first = passkey(1, ada.id);
    given_passkey(store, &first).await;
    let classical = StoredPasskey {
        algorithm: -7,
        public_key: vec![2; 77],
        ..passkey(2, ada.id)
    };
    given_passkey(store, &classical).await;
    given_passkey(store, &passkey(3, bob.id)).await;
    assert_eq!(
        store.delete_passkey_if_other(ada.id, first.id).await,
        Ok(false)
    );

    let second = StoredPasskey {
        algorithm: -50,
        ..passkey(4, ada.id)
    };
    given_passkey(store, &second).await;
    assert_eq!(
        store.delete_passkey_if_other(bob.id, first.id).await,
        Ok(false)
    );
    assert_eq!(
        store.delete_passkey_if_other(ada.id, first.id).await,
        Ok(true)
    );
    assert_eq!(store.find_passkey(&first.credential_id).await, Ok(None));
    assert_eq!(
        store.delete_passkey_if_other(ada.id, second.id).await,
        Ok(false)
    );
    let left: Vec<PasskeyId> = store
        .list_passkeys(ada.id)
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.id)
        .collect();
    assert_eq!(left, [classical.id, second.id]);
    // The identifier, the credential and the transport rows of the deleted passkey are free.
    given_passkey(store, &first).await;

    case.mark_user_deleted(ada.id, at(9)).await;
    assert_eq!(
        store.delete_passkey_if_other(ada.id, first.id).await,
        Ok(false)
    );
}

/// PKY-10, STO-3: two deletions of the last two ML-DSA passkeys of a user at the same time
/// delete one passkey. The other passkey stays as the sign-in method.
pub async fn pky_10_concurrent_deletions_of_the_last_two_ml_dsa_passkeys_keep_one<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let (first, second) = (passkey(1, ada.id), passkey(2, ada.id));
    given_passkey(store, &first).await;
    given_passkey(store, &second).await;
    let results = join_all(vec![
        store.delete_passkey_if_other(ada.id, first.id),
        store.delete_passkey_if_other(ada.id, second.id),
    ])
    .await;
    let deleted = results.iter().filter(|result| **result == Ok(true)).count();
    assert_eq!(deleted, 1, "{results:?}");
    assert_eq!(store.list_passkeys(ada.id).await.unwrap().len(), 1);
}

/// PKY-14: the delete keeps the last passkey of the user, of any algorithm. A passkey of a
/// different user and of a deleted user stays.
pub async fn pky_14_delete_passkey_if_any_other_keeps_the_last_passkey<S: ConformanceStore>(case: S)
where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let first = passkey(1, ada.id);
    given_passkey(store, &first).await;
    given_passkey(store, &passkey(3, bob.id)).await;
    assert_eq!(
        store.delete_passkey_if_any_other(ada.id, first.id).await,
        Ok(false)
    );
    let classical = StoredPasskey {
        algorithm: -8,
        public_key: vec![2; 44],
        ..passkey(2, ada.id)
    };
    given_passkey(store, &classical).await;
    assert_eq!(
        store.delete_passkey_if_any_other(bob.id, first.id).await,
        Ok(false)
    );
    // The classical passkey is a different passkey.
    assert_eq!(
        store.delete_passkey_if_any_other(ada.id, first.id).await,
        Ok(true)
    );
    assert_eq!(store.find_passkey(&first.credential_id).await, Ok(None));
    assert_eq!(
        store
            .delete_passkey_if_any_other(ada.id, classical.id)
            .await,
        Ok(false)
    );
    let left: Vec<PasskeyId> = store
        .list_passkeys(ada.id)
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.id)
        .collect();
    assert_eq!(left, [classical.id]);
    // The identifier, the credential and the transport rows of the deleted passkey are free.
    given_passkey(store, &first).await;

    case.mark_user_deleted(ada.id, at(9)).await;
    assert_eq!(
        store.delete_passkey_if_any_other(ada.id, first.id).await,
        Ok(false)
    );
}

/// PKY-14, STO-3: two deletions of the last two passkeys of a user at the same time delete one
/// passkey. The other passkey stays as the second factor.
pub async fn pky_14_concurrent_deletions_of_the_last_two_passkeys_keep_one<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let first = passkey(1, ada.id);
    let second = StoredPasskey {
        algorithm: -7,
        public_key: vec![2; 77],
        ..passkey(2, ada.id)
    };
    given_passkey(store, &first).await;
    given_passkey(store, &second).await;
    let results = join_all(vec![
        store.delete_passkey_if_any_other(ada.id, first.id),
        store.delete_passkey_if_any_other(ada.id, second.id),
    ])
    .await;
    let deleted = results.iter().filter(|result| **result == Ok(true)).count();
    assert_eq!(deleted, 1, "{results:?}");
    assert_eq!(store.list_passkeys(ada.id).await.unwrap().len(), 1);
}

/// Gives the passkey of the revocation for `passkey`.
fn revoked(passkey: &StoredPasskey) -> RevokedPasskey {
    RevokedPasskey {
        id: passkey.id,
        algorithm: passkey.algorithm,
        name: passkey.name.clone(),
    }
}

/// PKY-11, SES-11: the batch of a deny ends the open sign-ins and registrations of the user,
/// deletes the passkeys from `since` and deletes all sessions of the user. The older passkeys
/// and the rows of a different user stay. A repeat gives nothing.
pub async fn pky_11_revoke_deletes_the_new_passkeys_and_the_sessions_and_ends_the_open_challenges<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let (old, new, newest) = (passkey(1, ada.id), passkey(2, ada.id), passkey(3, ada.id));
    for passkey in [&newest, &old, &new, &passkey(4, bob.id)] {
        given_passkey(store, passkey).await;
    }
    let (first, second) = (
        given_session(store, 1, ada.id).await,
        given_session(store, 2, ada.id).await,
    );
    given_session(store, 3, bob.id).await;
    store
        .replace_challenge(&registration(5, ada.id))
        .await
        .unwrap();
    store
        .replace_challenge(&registration(6, bob.id))
        .await
        .unwrap();
    let (sign_in, other_sign_in) = (
        given_pending(store, 7, ada.id).await,
        given_pending(store, 8, bob.id).await,
    );

    let result = store
        .revoke_passkeys_added_since(ada.id, at(2), at(5))
        .await;
    let mut result = result.unwrap().into_result().unwrap();
    result.sessions.sort();
    let mut sessions = vec![first.id, second.id];
    sessions.sort();
    let expected = Revoked {
        passkeys: vec![revoked(&new), revoked(&newest)],
        sessions,
    };
    assert_eq!(result, expected);
    let left = store.list_passkeys(ada.id).await.unwrap();
    assert_eq!(left.iter().map(|p| p.id).collect::<Vec<_>>(), [old.id]);
    assert_eq!(store.list_passkeys(bob.id).await.unwrap().len(), 1);
    assert_eq!(store.list_sessions(ada.id, at(1)).await, Ok(Vec::new()));
    assert_eq!(store.list_sessions(bob.id, at(1)).await.unwrap().len(), 1);
    // The open registration of the user ends. A registration of a different user stays open.
    assert_eq!(claimed_at(store, 5).await, Some(at(5)));
    assert_eq!(claimed_at(store, 6).await, None);
    // The open sign-in of the user ends with the mark of a deny. A sign-in of a different user
    // stays open.
    let ended = read_challenge(store, sign_in.id).await;
    assert_eq!(
        (ended.denied_after_sign_in, ended.consumed_at),
        (Some(false), Some(at(5)))
    );
    let kept = read_challenge(store, other_sign_in.id).await;
    assert_eq!((kept.denied_after_sign_in, kept.consumed_at), (None, None));
    // The identifier, the credential and the transport rows of a deleted passkey are free.
    given_passkey(store, &new).await;
    store.delete_passkey(ada.id, new.id).await.unwrap();

    let again = store
        .revoke_passkeys_added_since(ada.id, at(2), at(6))
        .await;
    assert_eq!(again.unwrap().into_result(), Ok(Revoked::default()));
    assert_eq!(store.list_passkeys(ada.id).await.unwrap().len(), 1);
}

/// STO-19: the batch of a deny changes nothing for a deleted user.
pub async fn sto_19_revoke_changes_nothing_for_a_deleted_user<S: ConformanceStore>(case: S)
where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    given_passkey(store, &passkey(1, ada.id)).await;
    let session = given_session(store, 1, ada.id).await;
    let sign_in = given_pending(store, 2, ada.id).await;
    case.mark_user_deleted(ada.id, at(2)).await;
    let result = store
        .revoke_passkeys_added_since(ada.id, at(0), at(5))
        .await;
    assert_eq!(result.unwrap().into_result(), Ok(Revoked::default()));
    let plan = store.count_purge(ada.id).await.unwrap().unwrap();
    let passkeys = TableRows {
        table: "pqauth_passkeys",
        rows: 1,
    };
    assert!(plan.contains(&passkeys), "{plan:?}");
    // The functions do not show a row of a deleted user. Thus the case restores the user and
    // then reads the session and the open challenge, as the other STO-19 cases do.
    assert_eq!(store.restore_user(ada.id).await, Ok(true));
    let sessions = store.list_sessions(ada.id, at(1)).await.unwrap();
    assert_eq!(sessions, vec![(session, vec![password(0)])]);
    let kept = read_challenge(store, sign_in.id).await;
    assert_eq!((kept.denied_after_sign_in, kept.consumed_at), (None, None));
}

/// PKY-4, PKY-10: a use that keeps the counter writes the time and the backed-up flag, and the
/// counter stays. An unknown passkey and a passkey of a deleted user give `false`.
pub async fn pky_10_a_use_that_keeps_the_counter_writes_the_time_and_the_flag<S: ConformanceStore>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let written = passkey(1, ada.id);
    given_passkey(store, &written).await;
    let used = store.record_passkey_use_keeping_counter(written.id, true, at(200));
    assert_eq!(used.await, Ok(true));
    let found = store.find_passkey(&written.credential_id).await.unwrap();
    let expected = StoredPasskey {
        backed_up: true,
        last_used_at: Some(at(200)),
        ..written.clone()
    };
    assert_eq!(found, Some(expected));
    let unknown = store.record_passkey_use_keeping_counter(passkey_id(9), true, at(201));
    assert_eq!(unknown.await, Ok(false));
    case.mark_user_deleted(ada.id, at(202)).await;
    let deleted = store.record_passkey_use_keeping_counter(written.id, false, at(203));
    assert_eq!(deleted.await, Ok(false));
}

/// The open link `n` of a sign-up (CRD-4). The link has no user.
fn link(n: u8) -> Challenge {
    Challenge {
        purpose: ChallengePurpose::EmailVerification,
        max_attempts: 1,
        ..challenge(n, None)
    }
}

/// The new user `n` of a sign-up with a passkey, with a verified address (PKY-13).
fn new_user(n: u8, email: &str) -> pqauth_core::user::User {
    pqauth_core::user::User {
        email_verified_at: Some(at(5)),
        ..user(n, Some(email))
    }
}

/// Gives `true` if the store can claim the challenge `id` at `now`. The claim uses the
/// challenge.
async fn claims<S: ConformanceStore>(store: &S::Store, id: pqauth_types::ChallengeId) -> bool {
    store.claim_challenge(id, at(7)).await == Ok(true)
}

/// PKY-13: one batch claims the link and the challenge, and writes the user and the passkey. A
/// second sign-up with the same link writes nothing.
pub async fn pky_13_sign_up_with_passkey_claims_the_two_challenges_and_writes_the_user<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let open = link(1);
    store.create_challenge(&open).await.unwrap();
    store.create_challenge(&sign_up(2)).await.unwrap();
    store.create_challenge(&sign_up(3)).await.unwrap();
    let ada = new_user(4, "ada@example.com");
    let written = passkey(4, ada.id);
    let created = store.sign_up_with_passkey(&ada, &written, open.id, challenge_id(2), at(5));
    assert_eq!(created.await, Ok(PasskeySignUp::Created));
    assert_eq!(store.find_user(ada.id).await, Ok(Some(ada.clone())));
    assert_eq!(store.list_passkeys(ada.id).await, Ok(vec![written.clone()]));
    let found = store.find_sign_up_challenge(&digest(2)).await.unwrap();
    assert_eq!(found.unwrap().consumed_at, Some(at(5)));

    let bob = new_user(5, "bob@example.com");
    let again = passkey(5, bob.id);
    let created = store.sign_up_with_passkey(&bob, &again, open.id, challenge_id(3), at(6));
    assert_eq!(created.await, Ok(PasskeySignUp::LinkNotClaimed));
    assert_eq!(store.find_user(bob.id).await, Ok(None));
    assert_eq!(store.find_passkey(&again.credential_id).await, Ok(None));
    let found = store.find_sign_up_challenge(&digest(3)).await.unwrap();
    assert_eq!(found.unwrap().consumed_at, None);
}

/// PKY-13: a link or a challenge that is claimed, expired or unknown gives its own result. The
/// batch writes nothing, and it does not claim the other challenge.
pub async fn pky_13_a_sign_up_with_a_challenge_that_is_not_open_writes_nothing<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    for n in [1, 2, 3] {
        store.create_challenge(&link(n)).await.unwrap();
        store.create_challenge(&sign_up(10 + n)).await.unwrap();
    }
    assert_eq!(
        store.claim_challenge(challenge_id(1), at(5)).await,
        Ok(true)
    );
    assert_eq!(
        store.claim_challenge(challenge_id(12), at(5)).await,
        Ok(true)
    );
    let short = Challenge {
        expires_at: at(300),
        ..sign_up(14)
    };
    store.create_challenge(&short).await.unwrap();
    let not_claimed = Ok(PasskeySignUp::LinkNotClaimed);
    let no_challenge = Ok(PasskeySignUp::ChallengeNotClaimed);
    let cases = [
        // A claimed link, an expired link at the time of the write, and an unknown link.
        (challenge_id(1), challenge_id(13), at(6), not_claimed),
        (challenge_id(3), challenge_id(13), at(600), not_claimed),
        (challenge_id(9), challenge_id(13), at(6), not_claimed),
        // A claimed challenge, an expired challenge, and an unknown challenge.
        (challenge_id(2), challenge_id(12), at(6), no_challenge),
        (challenge_id(2), challenge_id(14), at(300), no_challenge),
        (challenge_id(2), challenge_id(19), at(6), no_challenge),
    ];
    for (n, (open, webauthn, now, result)) in (20..).zip(cases) {
        let user = new_user(n, &format!("new{n}@example.com"));
        let written = passkey(n, user.id);
        let created = store.sign_up_with_passkey(&user, &written, open, webauthn, now);
        assert_eq!(created.await, result, "{n}");
        assert_eq!(store.find_user(user.id).await, Ok(None), "{n}");
        assert_eq!(store.find_passkey(&written.credential_id).await, Ok(None));
    }
    // The batches that wrote nothing did not claim the open challenges.
    for open in [2, 3, 11, 13] {
        assert!(claims::<S>(store, challenge_id(open)).await, "{open}");
    }
}

/// PKY-13, STO-20: an existing address or credential gives its own result. The batch writes no
/// row, and the link and the challenge stay open for a correct sign-up.
pub async fn pky_13_an_existing_address_or_credential_writes_nothing_and_claims_nothing<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let first = passkey(1, ada.id);
    given_passkey(store, &first).await;
    let open = link(2);
    store.create_challenge(&open).await.unwrap();
    store.create_challenge(&sign_up(3)).await.unwrap();
    let webauthn = challenge_id(3);

    // The address of Ada in a different case (CRD-1).
    let same_address = new_user(4, "USER1@example.com");
    let written = passkey(4, same_address.id);
    let created = store.sign_up_with_passkey(&same_address, &written, open.id, webauthn, at(5));
    assert_eq!(created.await, Err(StoreError::Constraint));
    let bob = new_user(4, "bob@example.com");
    let taken = StoredPasskey {
        credential_id: first.credential_id.clone(),
        ..passkey(4, bob.id)
    };
    let created = store.sign_up_with_passkey(&bob, &taken, open.id, webauthn, at(5));
    assert_eq!(created.await, Ok(PasskeySignUp::CredentialTaken));
    let incorrect = StoredPasskey {
        algorithm: -257,
        ..passkey(4, bob.id)
    };
    let created = store.sign_up_with_passkey(&bob, &incorrect, open.id, webauthn, at(5));
    assert_eq!(created.await, Err(StoreError::Constraint));
    assert_eq!(store.find_user(bob.id).await, Ok(None));
    assert_eq!(store.list_passkeys(ada.id).await, Ok(vec![first]));

    // No principal, user, passkey or claim stayed. Thus the same identifiers can sign up now.
    let correct = passkey(4, bob.id);
    let created = store.sign_up_with_passkey(&bob, &correct, open.id, webauthn, at(6));
    assert_eq!(created.await, Ok(PasskeySignUp::Created));
    assert_eq!(store.list_passkeys(bob.id).await, Ok(vec![correct]));
}

/// PKY-13, STO-13: the results come in the sequence of the trait. An incorrect value, then the
/// link, then the challenge, then the user, then the credential.
pub async fn pky_13_sign_up_with_passkey_gives_the_results_in_the_sequence_of_the_trait<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let first = passkey(1, ada.id);
    given_passkey(store, &first).await;
    store.create_challenge(&link(2)).await.unwrap();
    store.create_challenge(&sign_up(3)).await.unwrap();
    let unknown = challenge_id(9);
    // The address and the credential of Ada.
    let user = new_user(4, "user1@example.com");
    let taken = StoredPasskey {
        credential_id: first.credential_id.clone(),
        ..passkey(4, user.id)
    };
    let incorrect = StoredPasskey {
        algorithm: -257,
        ..taken.clone()
    };
    let created = store.sign_up_with_passkey(&user, &incorrect, unknown, unknown, at(5));
    assert_eq!(created.await, Err(StoreError::Constraint));
    let created = store.sign_up_with_passkey(&user, &taken, unknown, unknown, at(5));
    assert_eq!(created.await, Ok(PasskeySignUp::LinkNotClaimed));
    let created = store.sign_up_with_passkey(&user, &taken, challenge_id(2), unknown, at(5));
    assert_eq!(created.await, Ok(PasskeySignUp::ChallengeNotClaimed));
    let open = (challenge_id(2), challenge_id(3));
    let created = store.sign_up_with_passkey(&user, &taken, open.0, open.1, at(5));
    assert_eq!(created.await, Err(StoreError::Constraint));
    let other = new_user(4, "carol@example.com");
    let taken = StoredPasskey {
        user_id: other.id,
        ..taken
    };
    let created = store.sign_up_with_passkey(&other, &taken, open.0, open.1, at(5));
    assert_eq!(created.await, Ok(PasskeySignUp::CredentialTaken));
    assert_eq!(store.find_user(other.id).await, Ok(None));
}

/// PKY-13: of sign-ups with one link at the same time, one creates a user.
pub async fn pky_13_concurrent_sign_ups_with_one_link_create_one_user<S: ConformanceStore>(case: S)
where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let open = link(1);
    store.create_challenge(&open).await.unwrap();
    let users: Vec<_> = (2..=7)
        .map(|n| new_user(n, &format!("new{n}@example.com")))
        .collect();
    let passkeys: Vec<_> = users.iter().map(|u| passkey(user_n(u), u.id)).collect();
    for user in &users {
        store
            .create_challenge(&sign_up(user_n(user)))
            .await
            .unwrap();
    }
    let calls = users.iter().zip(&passkeys).map(|(user, passkey)| {
        let webauthn = challenge_id(user_n(user));
        store.sign_up_with_passkey(user, passkey, open.id, webauthn, at(5))
    });
    let results = join_all(calls.collect()).await;
    let created = results.iter().filter(|r| **r == Ok(PasskeySignUp::Created));
    assert_eq!(created.count(), 1, "{results:?}");
    let refused = results
        .iter()
        .filter(|r| **r == Ok(PasskeySignUp::LinkNotClaimed));
    assert_eq!(refused.count(), 5, "{results:?}");
    let mut found = 0;
    for user in &users {
        if store.find_user(user.id).await.unwrap().is_some() {
            found += 1;
            assert_eq!(store.list_passkeys(user.id).await.unwrap().len(), 1);
        }
    }
    assert_eq!(found, 1);
}

/// The number `n` of a user of [`new_user`].
fn user_n(user: &pqauth_core::user::User) -> u8 {
    let name = user.name.as_deref().unwrap_or_default();
    name.trim_start_matches("User ").parse().unwrap()
}

/// PKY-13: a claim of the link for a password and a sign-up with a passkey at the same time
/// give one user. Only one of the two uses the link.
pub async fn pky_13_a_password_claim_and_a_passkey_sign_up_with_one_link_use_it_one_time<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    use core::future::Future;
    use core::pin::Pin;

    let store = case.store();
    let open = link(1);
    store.create_challenge(&open).await.unwrap();
    store.create_challenge(&sign_up(2)).await.unwrap();
    let ada = new_user(3, "ada@example.com");
    let written = passkey(3, ada.id);
    let calls: Vec<Pin<Box<dyn Future<Output = bool> + '_>>> = vec![
        Box::pin(async { store.claim_challenge(open.id, at(5)).await == Ok(true) }),
        Box::pin(async {
            let created =
                store.sign_up_with_passkey(&ada, &written, open.id, challenge_id(2), at(5));
            created.await == Ok(PasskeySignUp::Created)
        }),
    ];
    let results = join_all(calls).await;
    assert_eq!(results.iter().filter(|won| **won).count(), 1, "{results:?}");
    let user = store.find_user(ada.id).await.unwrap();
    assert_eq!(user.is_some(), results[1], "{results:?}");
}

/// PKY-13: the batch claims two different challenges. One open challenge as the link and as the
/// challenge gives `ChallengeNotClaimed`. The batch writes nothing.
pub async fn pky_13_one_challenge_as_the_link_and_as_the_challenge_writes_nothing<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: PasskeyStore,
{
    let store = case.store();
    let open = link(1);
    store.create_challenge(&open).await.unwrap();
    let ada = new_user(2, "ada@example.com");
    let written = passkey(2, ada.id);
    let created = store.sign_up_with_passkey(&ada, &written, open.id, open.id, at(5));
    assert_eq!(created.await, Ok(PasskeySignUp::ChallengeNotClaimed));
    assert_eq!(store.find_user(ada.id).await, Ok(None));
    assert_eq!(store.find_passkey(&written.credential_id).await, Ok(None));
}
