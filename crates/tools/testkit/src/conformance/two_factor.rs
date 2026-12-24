//! The cases of `TwoFactorStore`: the TOTP factor and the recovery codes (TFA-3, TFA-4,
//! TFA-8, STO-14, STO-19).

use pqauth_core::device::{DeviceStore as _, KnownDevice};
use pqauth_core::store::StoreError;
use pqauth_core::user::{TableRows, UserStore as _};
use pqauth_crypto::mac::Tag;
use pqauth_crypto::seal::Sealed;
use pqauth_two_factor::store::{
    FactorRemoval, NewRecoveryCode, PasskeyFactorEnabled, StoredTotp, TotpAlgorithm, TotpStatus,
    TwoFactorStore,
};
use pqauth_types::{ChallengeId, EnrollmentId, PrincipalId, RecoveryCodeId, Timestamp, UserId};

use super::fixtures::{at, challenge_id, device, device_id, given_pending, given_user, user_id};
use super::join::join_all;
use super::{ConformanceStore, RecoveryCodeRow};

/// A pending factor of `user`, created at `at(seconds)`, with a sealed blob of the bytes `n`.
/// The enrollment identifier comes from `n` and the time.
fn pending(user: UserId, n: u8, seconds: i64) -> StoredTotp {
    let mut blob = vec![1, 1, 0, 0, 0, 7];
    blob.extend_from_slice(&[n; 56]);
    StoredTotp {
        user_id: user,
        enrollment: EnrollmentId::new(at(seconds), [n; 10]).unwrap(),
        secret: Sealed::from_bytes(&blob),
        algorithm: TotpAlgorithm::Sha256,
        status: TotpStatus::Pending,
        last_step: None,
        created_at: at(seconds),
        confirmed_at: None,
    }
}

/// A sealed blob under the key version `version`, with the bytes `n`.
fn sealed(version: u8, n: u8) -> Sealed {
    let mut blob = vec![1, 1, 0, 0, 0, version];
    blob.extend_from_slice(&[n; 56]);
    Sealed::from_bytes(&blob)
}

/// A set of `count` codes. The MAC of each code is the byte `first + index`.
fn codes(first: u8, count: u8) -> Vec<NewRecoveryCode> {
    (0..count)
        .map(|index| NewRecoveryCode {
            id: RecoveryCodeId::new(at(0), [first + index; 10]).unwrap(),
            mac: tag(first + index),
            created_at: at(10),
        })
        .collect()
}

fn tag(n: u8) -> Tag {
    Tag::new(3, [n; 32])
}

/// Writes a pending factor of `user` at `at(0)` and makes it active with the step 100 and
/// the codes of `codes(first, 3)`.
async fn given_active<S: TwoFactorStore>(store: &S, user: UserId, first: u8) {
    assert_eq!(
        store.write_pending_totp(&pending(user, 1, 0)).await,
        Ok(true)
    );
    let set = codes(first, 3);
    let activated = store
        .activate_totp(&pending(user, 1, 0), 100, at(10), at(-600), &set)
        .await;
    assert_eq!(activated, Ok(true));
}

/// TFA-3, STO-18: a pending factor reads back with each column, also the null columns.
pub async fn tfa_3_write_pending_totp_then_find_gives_the_same_row<S: ConformanceStore>(case: S)
where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    assert_eq!(store.find_totp(ada.id).await, Ok(None));
    let row = pending(ada.id, 1, 0);
    assert_eq!(store.write_pending_totp(&row).await, Ok(true));
    assert_eq!(store.find_totp(ada.id).await, Ok(Some(row)));
    assert_eq!(store.find_totp(user_id(9)).await, Ok(None));
    assert_eq!(
        store.write_pending_totp(&pending(user_id(9), 1, 0)).await,
        Err(pqauth_core::store::StoreError::Constraint)
    );
}

/// TFA-3: a new enrollment replaces a pending factor, but never an active factor.
pub async fn tfa_3_write_pending_totp_replaces_only_a_pending_factor<S: ConformanceStore>(case: S)
where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    store
        .write_pending_totp(&pending(ada.id, 1, 0))
        .await
        .unwrap();
    let newer = pending(ada.id, 2, 5);
    assert_eq!(store.write_pending_totp(&newer).await, Ok(true));
    assert_eq!(store.find_totp(ada.id).await, Ok(Some(newer.clone())));
    assert_eq!(
        store
            .activate_totp(&newer, 100, at(10), at(-600), &[])
            .await,
        Ok(true)
    );
    assert_eq!(
        store.write_pending_totp(&pending(ada.id, 3, 20)).await,
        Ok(false)
    );
    let found = store.find_totp(ada.id).await.unwrap().unwrap();
    assert_eq!(found.status, TotpStatus::Active);
    assert_eq!(found.secret, pending(ada.id, 2, 5).secret);
}

/// TFA-3, TFA-4: the activation needs a pending factor that did not expire. It writes the
/// step, the time and the codes.
pub async fn tfa_3_activate_totp_needs_a_pending_factor_that_did_not_expire<S: ConformanceStore>(
    case: S,
) where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let set = codes(1, 10);
    assert_eq!(
        store
            .activate_totp(&pending(ada.id, 1, 0), 100, at(10), at(-600), &set)
            .await,
        Ok(false)
    );
    store
        .write_pending_totp(&pending(ada.id, 1, 0))
        .await
        .unwrap();
    // The factor of at(0) expired for a limit of at(0).
    assert_eq!(
        store
            .activate_totp(&pending(ada.id, 1, 0), 100, at(600), at(0), &set)
            .await,
        Ok(false)
    );
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(0));
    assert_eq!(
        store
            .activate_totp(&pending(ada.id, 1, 0), 100, at(599), at(-1), &set)
            .await,
        Ok(true)
    );
    let found = store.find_totp(ada.id).await.unwrap().unwrap();
    assert_eq!(found.status, TotpStatus::Active);
    assert_eq!(found.last_step, Some(100));
    assert_eq!(found.confirmed_at, Some(at(599)));
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(10));
    // An active factor cannot become active a second time.
    assert_eq!(
        store
            .activate_totp(&pending(ada.id, 1, 0), 200, at(600), at(-1), &codes(20, 2))
            .await,
        Ok(false)
    );
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(10));
}

/// TFA-3: the server never accepts a step two times, or a step before the last step.
pub async fn tfa_3_accept_totp_step_refuses_a_used_or_earlier_step<S: ConformanceStore>(case: S)
where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    store
        .write_pending_totp(&pending(ada.id, 1, 0))
        .await
        .unwrap();
    // A pending factor accepts no step.
    assert_eq!(
        store.accept_totp_step(&pending(ada.id, 1, 0), 50).await,
        Ok(false)
    );
    store
        .activate_totp(&pending(ada.id, 1, 0), 100, at(10), at(-600), &[])
        .await
        .unwrap();
    assert_eq!(
        store.accept_totp_step(&pending(ada.id, 1, 0), 100).await,
        Ok(false)
    );
    assert_eq!(
        store.accept_totp_step(&pending(ada.id, 1, 0), 99).await,
        Ok(false)
    );
    assert_eq!(
        store.accept_totp_step(&pending(ada.id, 1, 0), 101).await,
        Ok(true)
    );
    assert_eq!(
        store.accept_totp_step(&pending(ada.id, 1, 0), 101).await,
        Ok(false)
    );
    let found = store.find_totp(ada.id).await.unwrap().unwrap();
    assert_eq!(found.last_step, Some(101));
    assert_eq!(
        store
            .accept_totp_step(&pending(user_id(9), 1, 0), 500)
            .await,
        Ok(false)
    );
}

/// TFA-3: the activation and the acceptance of a step change the row only for the
/// enrollment that the server examined. A newer enrollment stays pending.
pub async fn tfa_3_activate_and_accept_need_the_examined_enrollment<S: ConformanceStore>(case: S)
where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let examined = pending(ada.id, 1, 0);
    store.write_pending_totp(&examined).await.unwrap();
    let newer = pending(ada.id, 2, 5);
    store.write_pending_totp(&newer).await.unwrap();
    assert_eq!(
        store
            .activate_totp(&examined, 100, at(10), at(-600), &codes(1, 3))
            .await,
        Ok(false)
    );
    assert_eq!(store.find_totp(ada.id).await, Ok(Some(newer.clone())));
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(0));
    assert_eq!(
        store
            .activate_totp(&newer, 100, at(10), at(-600), &codes(1, 3))
            .await,
        Ok(true)
    );
    // The acceptance of a step needs the active enrollment.
    assert_eq!(store.accept_totp_step(&examined, 101).await, Ok(false));
    assert_eq!(store.accept_totp_step(&newer, 101).await, Ok(true));
    let found = store.find_totp(ada.id).await.unwrap().unwrap();
    assert_eq!(found.last_step, Some(101));
}

/// CRY-3: the activation and the acceptance of a step write the secret of the given row and
/// its key version. Thus the server seals a secret again at the next write of its row.
pub async fn cry_3_activate_and_accept_write_the_sealed_secret_of_the_row<S: ConformanceStore>(
    case: S,
) where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let row = pending(ada.id, 1, 0);
    store.write_pending_totp(&row).await.unwrap();
    let mut resealed = row.clone();
    resealed.secret = sealed(8, 5);
    assert_eq!(
        store
            .activate_totp(&resealed, 100, at(10), at(-600), &[])
            .await,
        Ok(true)
    );
    let found = store.find_totp(ada.id).await.unwrap().unwrap();
    assert_eq!(found.secret, sealed(8, 5));
    resealed.secret = sealed(9, 6);
    assert_eq!(store.accept_totp_step(&resealed, 101).await, Ok(true));
    let found = store.find_totp(ada.id).await.unwrap().unwrap();
    assert_eq!(found.secret, sealed(9, 6));
    assert_eq!(found.secret.key_version(), Some(9));
    assert_eq!(found.last_step, Some(101));
}

/// TFA-3, ARC-6: of n requests with the same step at the same time, exactly one wins.
pub async fn tfa_3_concurrent_accepts_of_one_step_give_one_success<S: ConformanceStore>(case: S)
where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    given_active(store, ada.id, 1).await;
    let row = pending(ada.id, 1, 0);
    let accepts = (0..8).map(|_| store.accept_totp_step(&row, 101)).collect();
    let results = join_all(accepts).await;
    let wins = results.iter().filter(|r| **r == Ok(true)).count();
    assert_eq!(wins, 1, "{results:?}");
    assert!(results.iter().all(Result::is_ok), "{results:?}");
}

/// TFA-4: a code is used one time. The batch gives the count of the codes that remain.
pub async fn tfa_4_use_recovery_code_uses_a_code_one_time<S: ConformanceStore>(case: S)
where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    given_active(store, ada.id, 1).await;
    given_active(store, bob.id, 20).await;
    assert_eq!(
        store.use_recovery_code(ada.id, &tag(2), at(20)).await,
        Ok(Some(2))
    );
    assert_eq!(
        store.use_recovery_code(ada.id, &tag(2), at(21)).await,
        Ok(None)
    );
    // The code of a different user does not count for this user.
    assert_eq!(
        store.use_recovery_code(ada.id, &tag(20), at(22)).await,
        Ok(None)
    );
    assert_eq!(
        store.use_recovery_code(ada.id, &tag(99), at(22)).await,
        Ok(None)
    );
    // The same bytes under a different key version are a different MAC.
    let other_version = Tag::new(4, [1; 32]);
    assert_eq!(
        store
            .use_recovery_code(ada.id, &other_version, at(22))
            .await,
        Ok(None)
    );
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(2));
    assert_eq!(store.count_recovery_codes(bob.id).await, Ok(3));
}

/// TFA-4, ARC-6: two requests at the same time cannot both use one code.
pub async fn tfa_4_concurrent_uses_of_one_code_give_one_success<S: ConformanceStore>(case: S)
where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    given_active(store, ada.id, 1).await;
    let code = tag(1);
    let uses = (0..8)
        .map(|_| store.use_recovery_code(ada.id, &code, at(20)))
        .collect();
    let results = join_all(uses).await;
    let wins: Vec<_> = results
        .iter()
        .filter(|r| matches!(r, Ok(Some(_))))
        .collect();
    assert_eq!(wins, vec![&Ok(Some(2))], "{results:?}");
    assert!(results.iter().all(Result::is_ok), "{results:?}");
}

/// TFA-4: a new set needs an active factor and replaces the old set.
pub async fn tfa_4_replace_recovery_codes_replaces_the_set_of_an_active_factor<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    assert_eq!(
        store.replace_recovery_codes(ada.id, &codes(1, 3)).await,
        Ok(false)
    );
    store
        .write_pending_totp(&pending(ada.id, 1, 0))
        .await
        .unwrap();
    assert_eq!(
        store.replace_recovery_codes(ada.id, &codes(1, 3)).await,
        Ok(false)
    );
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(0));
    store
        .activate_totp(&pending(ada.id, 1, 0), 100, at(10), at(-600), &codes(1, 3))
        .await
        .unwrap();
    store
        .use_recovery_code(ada.id, &tag(1), at(20))
        .await
        .unwrap();
    assert_eq!(
        store.replace_recovery_codes(ada.id, &codes(30, 10)).await,
        Ok(true)
    );
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(10));
    assert_eq!(
        store.use_recovery_code(ada.id, &tag(2), at(21)).await,
        Ok(None)
    );
    assert_eq!(
        store.use_recovery_code(ada.id, &tag(30), at(21)).await,
        Ok(Some(9))
    );
}

/// The rows that `set` gives: each column of each code, and no `used_at` time.
/// The rows are in the sequence of the identifiers.
fn rows_of(set: &[NewRecoveryCode]) -> Vec<RecoveryCodeRow> {
    let mut rows: Vec<RecoveryCodeRow> = set
        .iter()
        .map(|code| {
            let mac = code.mac;
            let bytes = *mac.as_bytes();
            (code.id, mac.version(), bytes, code.created_at, None)
        })
        .collect();
    rows.sort_unstable();
    rows
}

/// Ten codes with two key versions. Each code has its own identifier, MAC and time.
fn mixed_codes(first: u8) -> Vec<NewRecoveryCode> {
    let mut set = codes(first, 10);
    for (index, code) in (0_u8..).zip(&mut set) {
        code.mac = Tag::new(3 + u32::from(index % 2), [first + 100 - index; 32]);
        code.created_at = at(60 - i64::from(index));
    }
    set
}

/// TFA-4, STO-4: the activation, the import and the replacement store each column of each of
/// the ten codes. The codes of one set can have different key versions and times.
pub async fn tfa_4_each_write_of_the_codes_stores_each_column_of_each_code<S: ConformanceStore>(
    case: S,
) where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;

    let activated = mixed_codes(1);
    let row = pending(ada.id, 1, 0);
    assert_eq!(store.write_pending_totp(&row).await, Ok(true));
    let done = store.activate_totp(&row, 100, at(10), at(-600), &activated);
    assert_eq!(done.await, Ok(true));
    assert_eq!(case.recovery_code_rows(ada.id).await, rows_of(&activated));

    let import = mixed_codes(20);
    let done = store.import_totp(&imported(bob.id, 2), &import).await;
    assert_eq!(done, Ok(true));
    assert_eq!(case.recovery_code_rows(bob.id).await, rows_of(&import));

    let replaced = mixed_codes(40);
    let done = store.replace_recovery_codes(ada.id, &replaced).await;
    assert_eq!(done, Ok(true));
    assert_eq!(case.recovery_code_rows(ada.id).await, rows_of(&replaced));
    assert_eq!(case.recovery_code_rows(bob.id).await, rows_of(&import));
}

/// TFA-4: an empty set is not an error. The activation, the import and the replacement then
/// write no code, and the replacement deletes the old set. The activation and the import
/// write the active factor.
pub async fn tfa_4_an_empty_set_of_codes_writes_no_row<S: ConformanceStore>(case: S)
where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;

    let row = pending(ada.id, 1, 0);
    assert_eq!(store.write_pending_totp(&row).await, Ok(true));
    let done = store.activate_totp(&row, 100, at(10), at(-600), &[]).await;
    assert_eq!(done, Ok(true));
    let activated = StoredTotp {
        status: TotpStatus::Active,
        last_step: Some(100),
        confirmed_at: Some(at(10)),
        ..row
    };
    assert_eq!(store.find_totp(ada.id).await, Ok(Some(activated)));
    assert_eq!(case.recovery_code_rows(ada.id).await, []);

    let import = imported(bob.id, 2);
    assert_eq!(store.import_totp(&import, &[]).await, Ok(true));
    assert_eq!(store.find_totp(bob.id).await, Ok(Some(import)));
    assert_eq!(case.recovery_code_rows(bob.id).await, []);

    let set = codes(1, 3);
    assert_eq!(store.replace_recovery_codes(ada.id, &set).await, Ok(true));
    assert_eq!(case.recovery_code_rows(ada.id).await.len(), 3);
    assert_eq!(store.replace_recovery_codes(ada.id, &[]).await, Ok(true));
    assert_eq!(case.recovery_code_rows(ada.id).await, []);
}

/// TFA-4, STO-3: a set with a duplicate MAC writes no row.
pub async fn sto_3_a_set_with_a_duplicate_code_writes_nothing<S: ConformanceStore>(case: S)
where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    given_active(store, ada.id, 1).await;
    let mut set = codes(40, 3);
    set[2].mac = set[0].mac;
    assert_eq!(
        store.replace_recovery_codes(ada.id, &set).await,
        Err(pqauth_core::store::StoreError::Constraint)
    );
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(3));
    assert_eq!(
        store.use_recovery_code(ada.id, &tag(1), at(20)).await,
        Ok(Some(2))
    );
}

/// TFA-4, STO-3: of n replacements of one user at the same time, one set stays.
pub async fn tfa_4_concurrent_replacements_leave_one_set<S: ConformanceStore>(case: S)
where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    given_active(store, ada.id, 1).await;
    let sets: Vec<Vec<NewRecoveryCode>> = (0..4).map(|n| codes(50 + n * 10, 10)).collect();
    let replacements = sets
        .iter()
        .map(|set| store.replace_recovery_codes(ada.id, set))
        .collect();
    let results = join_all(replacements).await;
    assert!(results.iter().all(|r| *r == Ok(true)), "{results:?}");
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(10));
    // Ten rows of different sets are not one set.
    let rows = case.recovery_code_rows(ada.id).await;
    assert!(sets.iter().any(|set| rows == rows_of(set)), "{rows:?}");
}

/// TFA-8: the removal deletes the factor and the codes of the user only.
pub async fn tfa_8_delete_totp_deletes_the_factor_and_the_codes_of_the_user<S: ConformanceStore>(
    case: S,
) where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    given_active(store, ada.id, 1).await;
    given_active(store, bob.id, 20).await;
    assert_eq!(store.delete_totp(ada.id).await, Ok(true));
    assert_eq!(store.find_totp(ada.id).await, Ok(None));
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(0));
    assert_eq!(store.delete_totp(ada.id).await, Ok(false));
    assert_eq!(store.count_recovery_codes(bob.id).await, Ok(3));
    // A pending factor is not an active factor.
    store
        .write_pending_totp(&pending(ada.id, 1, 0))
        .await
        .unwrap();
    assert_eq!(store.delete_totp(ada.id).await, Ok(false));
    assert_eq!(store.find_totp(ada.id).await, Ok(None));
}

/// TFA-8: the removal of an enrollment deletes the factor and the codes only if the factor is
/// this enrollment and is active. If not, no row changes and the skips stay (TFA-5).
pub async fn tfa_8_delete_enrollment_deletes_only_the_active_factor_of_the_enrollment<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    given_active(store, ada.id, 1).await;
    given_active(store, bob.id, 20).await;
    let factor = store.find_totp(ada.id).await.unwrap().unwrap();
    let before = given_skip(store, ada.id, 1).await;

    let different = pending(ada.id, 2, 5).enrollment;
    assert_eq!(store.delete_enrollment(ada.id, different).await, Ok(false));
    assert_eq!(store.find_totp(ada.id).await, Ok(Some(factor.clone())));
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(3));
    assert_eq!(skip_of(store, ada.id).await, Some(at(300)));

    let own = factor.enrollment;
    assert_eq!(store.delete_enrollment(ada.id, own).await, Ok(true));
    assert_eq!(store.find_totp(ada.id).await, Ok(None));
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(0));
    assert_skips_ended(store, ada.id, 1, before).await;
    assert_eq!(store.delete_enrollment(ada.id, own).await, Ok(false));
    assert_eq!(store.count_recovery_codes(bob.id).await, Ok(3));

    // A pending factor is not an active factor.
    let row = pending(ada.id, 1, 0);
    store.write_pending_totp(&row).await.unwrap();
    assert_eq!(store.delete_enrollment(ada.id, own).await, Ok(false));
    assert_eq!(store.find_totp(ada.id).await, Ok(Some(row)));
}

/// STO-19: the reads and the writes of a sign-in ignore a deleted user. A restore brings
/// back the rows.
pub async fn sto_19_the_two_factor_rows_of_a_deleted_user_do_not_operate<S: ConformanceStore>(
    case: S,
) where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    given_active(store, ada.id, 1).await;
    case.mark_user_deleted(ada.id, at(15)).await;
    assert_eq!(store.find_totp(ada.id).await, Ok(None));
    assert_eq!(
        store.accept_totp_step(&pending(ada.id, 1, 0), 101).await,
        Ok(false)
    );
    assert_eq!(
        store.use_recovery_code(ada.id, &tag(1), at(20)).await,
        Ok(None)
    );
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(0));
    assert_eq!(store.restore_user(ada.id).await, Ok(true));
    assert!(store.find_totp(ada.id).await.unwrap().is_some());
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(3));
}

/// STO-14: the purge of the principal deletes the factor and the codes.
pub async fn sto_14_deleting_the_principal_deletes_the_two_factor_rows<S: ConformanceStore>(case: S)
where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    given_active(store, ada.id, 1).await;
    case.mark_user_deleted(ada.id, at(15)).await;
    case.delete_principal(PrincipalId::from(ada.id)).await;
    assert_eq!(store.restore_user(ada.id).await, Ok(false));
    // A new user with the same identifier has no factor and no code.
    let again = given_user(store, 1).await;
    assert_eq!(store.find_totp(again.id).await, Ok(None));
    assert_eq!(store.count_recovery_codes(again.id).await, Ok(0));
}

/// STO-19: the plan of a purge counts the factor and the codes of the user.
pub async fn sto_19_count_purge_counts_the_two_factor_rows<S: ConformanceStore>(case: S)
where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    given_active(store, ada.id, 1).await;
    given_active(store, bob.id, 20).await;
    case.mark_user_deleted(ada.id, at(15)).await;
    let plan = store.count_purge(ada.id).await.unwrap().unwrap();
    let rows = |table: &str| plan.iter().find(|row| row.table == table).copied();
    assert_eq!(
        rows("pqauth_totp"),
        Some(TableRows {
            table: "pqauth_totp",
            rows: 1
        })
    );
    assert_eq!(
        rows("pqauth_recovery_codes"),
        Some(TableRows {
            table: "pqauth_recovery_codes",
            rows: 3
        })
    );
}

/// CRY-3: during a key rotation, an instance with only the old key accepts a later step. The
/// store records the step, but it keeps the secret that a newer key version sealed.
pub async fn cry_3_accept_totp_step_keeps_a_secret_under_a_newer_key_version<S: ConformanceStore>(
    case: S,
) where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    given_active(store, ada.id, 1).await;
    // The two instances examined the row under the version 7. The new instance writes first.
    let old = pending(ada.id, 1, 0);
    let mut new = old.clone();
    new.secret = sealed(8, 5);
    assert_eq!(store.accept_totp_step(&new, 101).await, Ok(true));
    assert_eq!(store.accept_totp_step(&old, 102).await, Ok(true));
    let found = store.find_totp(ada.id).await.unwrap().unwrap();
    assert_eq!(found.last_step, Some(102));
    assert_eq!(found.secret, sealed(8, 5));
    assert_eq!(store.count_totp_with_key_version(7).await, Ok(0));
    assert_eq!(store.count_totp_with_key_version(8).await, Ok(1));
}

/// CRY-3, PLT-3: the count of the TOTP rows under a key version. A pending row, an active
/// row and the row of a deleted user count.
pub async fn cry_3_count_totp_with_key_version_counts_the_rows_of_the_version<S: ConformanceStore>(
    case: S,
) where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let eve = given_user(store, 3).await;
    assert_eq!(store.count_totp_with_key_version(7).await, Ok(0));
    given_active(store, ada.id, 1).await;
    let row = pending(bob.id, 2, 0);
    store.write_pending_totp(&row).await.unwrap();
    let mut newer = pending(eve.id, 3, 0);
    newer.secret = sealed(8, 3);
    store.write_pending_totp(&newer).await.unwrap();
    assert_eq!(store.count_totp_with_key_version(7).await, Ok(2));
    assert_eq!(store.count_totp_with_key_version(8).await, Ok(1));
    assert_eq!(store.count_totp_with_key_version(9).await, Ok(0));
    case.mark_user_deleted(ada.id, at(15)).await;
    assert_eq!(store.count_totp_with_key_version(7).await, Ok(2));
}

/// CRY-3, PLT-3: the count of the recovery codes under a key version. A code of a deleted
/// user counts. A used code does not count, because the server never examines its MAC again.
pub async fn cry_3_count_recovery_codes_with_key_version_counts_the_unused_codes_of_the_version<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    assert_eq!(store.count_recovery_codes_with_key_version(3).await, Ok(0));
    given_active(store, ada.id, 1).await;
    given_active(store, bob.id, 20).await;
    let mut set = codes(40, 2);
    for code in &mut set {
        code.mac = Tag::new(4, *code.mac.as_bytes());
    }
    assert_eq!(store.replace_recovery_codes(bob.id, &set).await, Ok(true));
    assert_eq!(store.count_recovery_codes_with_key_version(3).await, Ok(3));
    assert_eq!(store.count_recovery_codes_with_key_version(4).await, Ok(2));
    assert_eq!(store.count_recovery_codes_with_key_version(5).await, Ok(0));
    store
        .use_recovery_code(ada.id, &tag(1), at(20))
        .await
        .unwrap();
    assert_eq!(store.count_recovery_codes_with_key_version(3).await, Ok(2));
    case.mark_user_deleted(ada.id, at(25)).await;
    assert_eq!(store.count_recovery_codes_with_key_version(3).await, Ok(2));
}

/// Writes the device `n` of `user` with a skip, and gives two sign-ins of the user that did
/// not set a skip: the first is completed, and the second is open (TFA-5).
async fn given_skip<S: pqauth_core::Store>(store: &S, user: UserId, n: u8) -> [ChallengeId; 2] {
    store.create_device(&device(n, user)).await.unwrap();
    let completed = given_pending(store, n, user).await.id;
    assert_eq!(store.claim_challenge(completed, at(1)).await, Ok(true));
    [completed, given_pending(store, n + 1, user).await.id]
}

async fn skip_of<S: pqauth_core::Store>(store: &S, user: UserId) -> Option<Timestamp> {
    let listed: Vec<KnownDevice> = store.list_devices(user, at(1)).await.unwrap();
    assert_eq!(listed.len(), 1);
    listed[0].skip_second_factor_until
}

/// After a change of a factor of `user`, no device has a skip, and no sign-in that started
/// before the change can set one. A sign-in that starts later can (TFA-5).
async fn assert_skips_ended<S: pqauth_core::Store>(
    store: &S,
    user: UserId,
    n: u8,
    before: [ChallengeId; 2],
) {
    assert_eq!(skip_of(store, user).await, None);
    store.claim_challenge(before[1], at(30)).await.unwrap();
    let set = |sign_in| store.set_device_skip(user, device_id(n), sign_in, at(400));
    assert_eq!(set(before[0]).await, Ok(false));
    assert_eq!(set(before[1]).await, Ok(false));
    assert_eq!(skip_of(store, user).await, None);
    let later = given_pending(store, n + 2, user).await.id;
    store.claim_challenge(later, at(30)).await.unwrap();
    assert_eq!(set(later).await, Ok(true));
}

/// TFA-5: each change of a factor clears the skips of the user in its batch. A sign-in that
/// started before the change cannot set a skip after it. The other users keep their skips.
pub async fn tfa_5_each_change_of_a_factor_ends_the_skips_of_the_user<S: ConformanceStore>(case: S)
where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let bob = given_user(store, 9).await;
    given_active(store, bob.id, 90).await;
    let other = given_skip(store, bob.id, 40).await;

    // A new factor.
    let ada = given_user(store, 1).await;
    let before = given_skip(store, ada.id, 1).await;
    given_active(store, ada.id, 1).await;
    assert_skips_ended(store, ada.id, 1, before).await;

    // A new set of recovery codes.
    let eve = given_user(store, 2).await;
    given_active(store, eve.id, 10).await;
    let before = given_skip(store, eve.id, 11).await;
    let replaced = store.replace_recovery_codes(eve.id, &codes(20, 2)).await;
    assert_eq!(replaced, Ok(true));
    assert_skips_ended(store, eve.id, 11, before).await;

    // The removal of the factor.
    let kim = given_user(store, 3).await;
    given_active(store, kim.id, 30).await;
    let before = given_skip(store, kim.id, 21).await;
    assert_eq!(store.delete_totp(kim.id).await, Ok(true));
    assert_skips_ended(store, kim.id, 21, before).await;

    assert_eq!(skip_of(store, bob.id).await, Some(at(300)));
    assert_eq!(
        store
            .set_device_skip(bob.id, device_id(40), other[0], at(400))
            .await,
        Ok(true)
    );
    assert_eq!(challenge_id(40), other[0]);
}

/// TFA-5: a call that changes no factor keeps the skips of the user.
pub async fn tfa_5_a_call_that_changes_no_factor_keeps_the_skips<S: ConformanceStore>(case: S)
where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let [completed, _] = given_skip(store, ada.id, 1).await;
    let row = pending(ada.id, 1, 0);
    assert_eq!(store.write_pending_totp(&row).await, Ok(true));
    assert_eq!(
        store.activate_totp(&row, 100, at(600), at(0), &[]).await,
        Ok(false)
    );
    assert_eq!(
        store.replace_recovery_codes(ada.id, &codes(1, 2)).await,
        Ok(false)
    );
    assert_eq!(store.delete_totp(ada.id).await, Ok(false));
    assert_eq!(skip_of(store, ada.id).await, Some(at(300)));
    assert_eq!(
        store
            .set_device_skip(ada.id, device_id(1), completed, at(400))
            .await,
        Ok(true)
    );
}

/// Gives the deny mark of the challenge `id`, and if a caller or a deny consumed it.
async fn mark_of<S: pqauth_core::Store>(store: &S, id: ChallengeId) -> (Option<bool>, bool) {
    let found = store.find_pending_sign_in(id).await.unwrap();
    let (challenge, _) = found.unwrap();
    (
        challenge.denied_after_sign_in,
        challenge.consumed_at.is_some(),
    )
}

/// TFA-4, TFA-5, SES-11: the removal by the application deletes the factor and the recovery
/// codes. It ends each second-factor sign-in of the user, also one that is in progress, and
/// each skip. The other users keep their rows.
pub async fn tfa_4_remove_factors_deletes_the_factors_and_ends_the_sign_ins_and_the_skips<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    given_active(store, ada.id, 1).await;
    given_active(store, bob.id, 20).await;
    let of_ada = given_skip(store, ada.id, 1).await;
    let of_bob = given_skip(store, bob.id, 11).await;

    assert_eq!(store.remove_factors(ada.id, at(30)).await, Ok(true));
    assert_eq!(store.find_totp(ada.id).await, Ok(None));
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(0));
    assert_eq!(mark_of(store, of_ada[0]).await, (Some(true), true));
    assert_eq!(mark_of(store, of_ada[1]).await, (Some(false), true));
    assert_skips_ended(store, ada.id, 1, of_ada).await;

    assert!(store.find_totp(bob.id).await.unwrap().is_some());
    assert_eq!(store.count_recovery_codes(bob.id).await, Ok(3));
    assert_eq!(mark_of(store, of_bob[0]).await, (None, true));
    assert_eq!(mark_of(store, of_bob[1]).await, (None, false));
    assert_eq!(skip_of(store, bob.id).await, Some(at(300)));
    assert_eq!(store.remove_factors(ada.id, at(31)).await, Ok(false));
}

/// TFA-4: for a user with no active factor, the removal deletes only a pending enrollment.
pub async fn tfa_4_remove_factors_with_no_active_factor_ends_no_sign_in<S: ConformanceStore>(
    case: S,
) where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let [_, open] = given_skip(store, ada.id, 1).await;
    let row = pending(ada.id, 1, 0);
    assert_eq!(store.write_pending_totp(&row).await, Ok(true));
    assert_eq!(store.remove_factors(ada.id, at(30)).await, Ok(false));
    assert_eq!(store.find_totp(ada.id).await, Ok(None));
    assert_eq!(mark_of(store, open).await, (None, false));
    assert_eq!(skip_of(store, ada.id).await, Some(at(300)));
}

/// TFA-4, STO-19: the removal does not change the rows of a deleted user. An unknown user
/// gives the same error.
pub async fn sto_19_remove_factors_refuses_a_deleted_and_an_unknown_user<S: ConformanceStore>(
    case: S,
) where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    given_active(store, ada.id, 1).await;
    case.mark_user_deleted(ada.id, at(20)).await;
    for user in [ada.id, user_id(2)] {
        assert_eq!(
            store.remove_factors(user, at(30)).await,
            Err(StoreError::Deleted)
        );
    }
    assert_eq!(store.restore_user(ada.id).await, Ok(true));
    assert!(store.find_totp(ada.id).await.unwrap().is_some());
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(3));
}

/// An imported factor of `user`: active from `at(40)`, with the secret bytes `n`.
fn imported(user: UserId, n: u8) -> StoredTotp {
    StoredTotp {
        status: TotpStatus::Active,
        confirmed_at: Some(at(40)),
        ..pending(user, n, 40)
    }
}

/// TFA-3, TFA-4, TFA-5: an import writes an active factor and the recovery codes. It replaces
/// a pending enrollment, and it ends the skips. It does not change an active factor.
pub async fn tfa_3_import_totp_writes_an_active_factor_one_time<S: ConformanceStore>(case: S)
where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let before = given_skip(store, ada.id, 1).await;
    assert_eq!(
        store.write_pending_totp(&pending(ada.id, 1, 0)).await,
        Ok(true)
    );
    let row = imported(ada.id, 2);
    assert_eq!(store.import_totp(&row, &codes(1, 3)).await, Ok(true));
    assert_eq!(store.find_totp(ada.id).await, Ok(Some(row.clone())));
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(3));
    assert_skips_ended(store, ada.id, 1, before).await;

    let second = imported(ada.id, 3);
    assert_eq!(store.import_totp(&second, &codes(10, 2)).await, Ok(false));
    assert_eq!(store.find_totp(ada.id).await, Ok(Some(row.clone())));
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(3));
    // The skip of the sign-in after the first import stays.
    assert_eq!(skip_of(store, ada.id).await, Some(at(400)));
    assert_eq!(store.accept_totp_step(&row, 1).await, Ok(true));
}

/// TFA-3, STO-3, STO-19: an import for a deleted or an unknown user, and an import with a
/// duplicate code, write nothing.
pub async fn tfa_3_import_totp_that_fails_writes_nothing<S: ConformanceStore>(case: S)
where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let mut duplicate = codes(1, 2);
    duplicate[1].mac = duplicate[0].mac;
    let row = imported(ada.id, 1);
    assert_eq!(
        store.import_totp(&row, &duplicate).await,
        Err(StoreError::Constraint)
    );
    assert_eq!(store.find_totp(ada.id).await, Ok(None));
    case.mark_user_deleted(ada.id, at(20)).await;
    for user in [ada.id, user_id(2)] {
        assert_eq!(
            store.import_totp(&imported(user, 1), &codes(1, 2)).await,
            Err(StoreError::Deleted)
        );
    }
    assert_eq!(store.count_totp_with_key_version(7).await, Ok(0));
}

/// TFA-3: two imports for one user at the same time give one success and one set of codes.
pub async fn tfa_3_concurrent_imports_give_one_success<S: ConformanceStore>(case: S)
where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let rows: Vec<_> = (0..4).map(|n| imported(ada.id, n + 1)).collect();
    let sets: Vec<_> = (0..4).map(|n| codes(1 + n * 10, 3)).collect();
    let imports = rows
        .iter()
        .zip(&sets)
        .map(|(row, set)| store.import_totp(row, set))
        .collect();
    let results = join_all(imports).await;
    let wins = results.iter().filter(|result| **result == Ok(true)).count();
    assert_eq!(wins, 1, "{results:?}");
    assert_eq!(results.iter().filter(|r| **r == Ok(false)).count(), 3);
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(3));
}

/// PKY-12, TFA-4, TFA-5: the choice of the passkey as a second factor writes the recovery codes
/// for a user with no TOTP factor, and it ends the skips. A second call writes nothing.
pub async fn pky_12_enable_passkey_factor_writes_the_choice_and_the_codes<S: ConformanceStore>(
    case: S,
) where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let before = given_skip(store, ada.id, 1).await;
    assert_eq!(store.has_passkey_factor(ada.id).await, Ok(false));
    let enabled = store
        .enable_passkey_factor(ada.id, at(5), &codes(1, 3))
        .await;
    assert_eq!(enabled, Ok(PasskeyFactorEnabled::WithNewCodes));
    assert_eq!(store.has_passkey_factor(ada.id).await, Ok(true));
    assert_eq!(store.has_passkey_factor(bob.id).await, Ok(false));
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(3));
    assert_skips_ended(store, ada.id, 1, before).await;

    // A second call writes nothing and keeps the skip of the later sign-in.
    let again = store
        .enable_passkey_factor(ada.id, at(6), &codes(10, 2))
        .await;
    assert_eq!(again, Ok(PasskeyFactorEnabled::AlreadyOn));
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(3));
    assert_eq!(skip_of(store, ada.id).await, Some(at(400)));
    assert_eq!(
        store.use_recovery_code(ada.id, &tag(1), at(7)).await,
        Ok(Some(2))
    );

    // A set with a duplicate code writes nothing (STO-3).
    let mut duplicate = codes(20, 2);
    duplicate[1].mac = duplicate[0].mac;
    let failed = store.enable_passkey_factor(bob.id, at(5), &duplicate).await;
    assert_eq!(failed, Err(StoreError::Constraint));
    assert_eq!(store.has_passkey_factor(bob.id).await, Ok(false));
    assert_eq!(store.count_recovery_codes(bob.id).await, Ok(0));
}

/// PKY-12: for a user with an active TOTP factor, the choice keeps the recovery codes.
pub async fn pky_12_enable_passkey_factor_keeps_the_codes_of_an_active_totp_factor<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    given_active(store, ada.id, 1).await;
    let before = given_skip(store, ada.id, 1).await;
    let enabled = store
        .enable_passkey_factor(ada.id, at(15), &codes(10, 2))
        .await;
    assert_eq!(enabled, Ok(PasskeyFactorEnabled::WithKeptCodes));
    assert_eq!(store.has_passkey_factor(ada.id).await, Ok(true));
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(3));
    assert_eq!(
        store.use_recovery_code(ada.id, &tag(10), at(16)).await,
        Ok(None)
    );
    assert_eq!(
        store.use_recovery_code(ada.id, &tag(1), at(16)).await,
        Ok(Some(2))
    );
    assert_skips_ended(store, ada.id, 1, before).await;

    // A pending factor is not an active factor.
    let bob = given_user(store, 2).await;
    store
        .write_pending_totp(&pending(bob.id, 2, 0))
        .await
        .unwrap();
    let enabled = store
        .enable_passkey_factor(bob.id, at(15), &codes(30, 2))
        .await;
    assert_eq!(enabled, Ok(PasskeyFactorEnabled::WithNewCodes));
    assert_eq!(store.count_recovery_codes(bob.id).await, Ok(2));
}

/// PKY-12: of four calls for one user at the same time, one writes the choice and its codes.
pub async fn pky_12_concurrent_enables_give_one_choice_and_one_set<S: ConformanceStore>(case: S)
where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let sets: Vec<_> = (0..4).map(|n| codes(1 + n * 10, 3)).collect();
    let calls = sets
        .iter()
        .map(|set| store.enable_passkey_factor(ada.id, at(5), set))
        .collect();
    let results = join_all(calls).await;
    let wins = results
        .iter()
        .filter(|r| **r == Ok(PasskeyFactorEnabled::WithNewCodes));
    assert_eq!(wins.count(), 1, "{results:?}");
    let on = results
        .iter()
        .filter(|r| **r == Ok(PasskeyFactorEnabled::AlreadyOn));
    assert_eq!(on.count(), 3, "{results:?}");
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(3));
}

/// PKY-12, TFA-5: the deletion of the choice deletes the codes of a user with no TOTP factor,
/// and it ends the skips. With no choice, the call changes nothing.
pub async fn pky_12_disable_passkey_factor_deletes_the_choice_and_the_last_codes<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let [completed, _] = given_skip(store, bob.id, 11).await;
    assert_eq!(store.disable_passkey_factor(bob.id).await, Ok(false));
    assert_eq!(skip_of(store, bob.id).await, Some(at(300)));
    let set = |sign_in| store.set_device_skip(bob.id, device_id(11), sign_in, at(400));
    assert_eq!(set(completed).await, Ok(true));

    store
        .enable_passkey_factor(ada.id, at(5), &codes(1, 3))
        .await
        .unwrap();
    let before = given_skip(store, ada.id, 1).await;
    assert_eq!(store.disable_passkey_factor(ada.id).await, Ok(true));
    assert_eq!(store.has_passkey_factor(ada.id).await, Ok(false));
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(0));
    assert_skips_ended(store, ada.id, 1, before).await;
    assert_eq!(store.disable_passkey_factor(ada.id).await, Ok(false));
}

/// PKY-12: the recovery codes stay while the user has TOTP or the choice. The removal of the
/// last of the two deletes them.
pub async fn pky_12_the_codes_stay_while_the_user_has_one_of_the_two_factors<S: ConformanceStore>(
    case: S,
) where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    // The removal of TOTP while the choice is on.
    let ada = given_user(store, 1).await;
    given_active(store, ada.id, 1).await;
    store
        .enable_passkey_factor(ada.id, at(15), &[])
        .await
        .unwrap();
    assert_eq!(store.delete_totp(ada.id).await, Ok(true));
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(3));
    assert_eq!(store.has_passkey_factor(ada.id).await, Ok(true));
    assert_eq!(store.disable_passkey_factor(ada.id).await, Ok(true));
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(0));

    // The removal of the choice while TOTP is active.
    let bob = given_user(store, 2).await;
    given_active(store, bob.id, 20).await;
    store
        .enable_passkey_factor(bob.id, at(15), &[])
        .await
        .unwrap();
    assert_eq!(store.disable_passkey_factor(bob.id).await, Ok(true));
    assert_eq!(store.count_recovery_codes(bob.id).await, Ok(3));
    assert_eq!(store.delete_totp(bob.id).await, Ok(true));
    assert_eq!(store.count_recovery_codes(bob.id).await, Ok(0));

    // The deletion of an enrollment while the choice is on.
    let eve = given_user(store, 3).await;
    given_active(store, eve.id, 40).await;
    store
        .enable_passkey_factor(eve.id, at(15), &[])
        .await
        .unwrap();
    let enrollment = pending(eve.id, 1, 0).enrollment;
    assert_eq!(store.delete_enrollment(eve.id, enrollment).await, Ok(true));
    assert_eq!(store.count_recovery_codes(eve.id).await, Ok(3));
}

/// PKY-12, TFA-4: a user with only the choice can make a new set of recovery codes.
pub async fn pky_12_replace_recovery_codes_accepts_the_choice<S: ConformanceStore>(case: S)
where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    store
        .enable_passkey_factor(ada.id, at(5), &codes(1, 3))
        .await
        .unwrap();
    let before = given_skip(store, ada.id, 1).await;
    assert_eq!(
        store.replace_recovery_codes(ada.id, &codes(20, 2)).await,
        Ok(true)
    );
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(2));
    assert_eq!(
        store.use_recovery_code(ada.id, &tag(1), at(6)).await,
        Ok(None)
    );
    assert_skips_ended(store, ada.id, 1, before).await;
}

/// PKY-12, TFA-4, SES-11: the removal by the application deletes the choice, the TOTP factor and
/// the codes, and it ends the sign-ins and the skips.
pub async fn pky_12_remove_factors_removes_the_choice_and_the_totp_factor<S: ConformanceStore>(
    case: S,
) where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    // Only the choice.
    let ada = given_user(store, 1).await;
    store
        .enable_passkey_factor(ada.id, at(5), &codes(1, 3))
        .await
        .unwrap();
    let of_ada = given_skip(store, ada.id, 1).await;
    assert_eq!(store.remove_factors(ada.id, at(30)).await, Ok(true));
    assert_eq!(store.has_passkey_factor(ada.id).await, Ok(false));
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(0));
    assert_eq!(mark_of(store, of_ada[0]).await, (Some(true), true));
    assert_eq!(mark_of(store, of_ada[1]).await, (Some(false), true));
    assert_skips_ended(store, ada.id, 1, of_ada).await;
    assert_eq!(store.remove_factors(ada.id, at(31)).await, Ok(false));

    // The choice and TOTP.
    let bob = given_user(store, 2).await;
    given_active(store, bob.id, 20).await;
    store
        .enable_passkey_factor(bob.id, at(15), &[])
        .await
        .unwrap();
    assert_eq!(store.remove_factors(bob.id, at(30)).await, Ok(true));
    assert_eq!(store.find_totp(bob.id).await, Ok(None));
    assert_eq!(store.has_passkey_factor(bob.id).await, Ok(false));
    assert_eq!(store.count_recovery_codes(bob.id).await, Ok(0));
}

/// PKY-12, STO-19: the choice of a deleted user does not operate, and no call changes it. A
/// restore brings it back.
pub async fn pky_12_sto_19_the_choice_of_a_deleted_user_does_not_operate<S: ConformanceStore>(
    case: S,
) where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    store
        .enable_passkey_factor(ada.id, at(5), &codes(1, 3))
        .await
        .unwrap();
    case.mark_user_deleted(ada.id, at(15)).await;
    assert_eq!(store.has_passkey_factor(ada.id).await, Ok(false));
    for user in [ada.id, user_id(2)] {
        let enabled = store
            .enable_passkey_factor(user, at(20), &codes(10, 2))
            .await;
        assert_eq!(enabled, Err(StoreError::Deleted));
        assert_eq!(store.disable_passkey_factor(user).await, Ok(false));
    }
    assert_eq!(store.restore_user(ada.id).await, Ok(true));
    assert_eq!(store.has_passkey_factor(ada.id).await, Ok(true));
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(3));
}

/// PKY-12, STO-14, STO-19: the plan of a purge counts the choice, and the purge deletes it.
pub async fn pky_12_sto_19_count_purge_counts_the_choice_and_the_purge_deletes_it<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    store
        .enable_passkey_factor(ada.id, at(5), &codes(1, 3))
        .await
        .unwrap();
    store
        .enable_passkey_factor(bob.id, at(5), &codes(10, 3))
        .await
        .unwrap();
    case.mark_user_deleted(ada.id, at(15)).await;
    let plan = store.count_purge(ada.id).await.unwrap().unwrap();
    let rows = |table: &str| plan.iter().find(|row| row.table == table).copied();
    let expected = |table, rows| Some(TableRows { table, rows });
    assert_eq!(
        rows("pqauth_passkey_factors"),
        expected("pqauth_passkey_factors", 1)
    );
    assert_eq!(
        rows("pqauth_recovery_codes"),
        expected("pqauth_recovery_codes", 3)
    );
    assert_eq!(rows("pqauth_totp"), expected("pqauth_totp", 0));
    case.delete_principal(PrincipalId::from(ada.id)).await;
    let again = given_user(store, 1).await;
    assert_eq!(store.has_passkey_factor(again.id).await, Ok(false));
    assert_eq!(store.has_passkey_factor(bob.id).await, Ok(true));
}

/// PKY-12, TFA-8: the conditional deletion of TOTP needs an active factor and the choice. The
/// codes stay, and the call ends the skips. A deleted user has no factor (STO-19).
pub async fn pky_12_tfa_8_delete_totp_if_passkey_factor_needs_the_choice<S: ConformanceStore>(
    case: S,
) where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let delete = || store.delete_totp_if_passkey_factor(ada.id);
    assert_eq!(delete().await, Ok(FactorRemoval::NotFound));
    given_active(store, ada.id, 1).await;
    assert_eq!(delete().await, Ok(FactorRemoval::LastFactor));
    assert!(store.find_totp(ada.id).await.unwrap().is_some());
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(3));
    store
        .enable_passkey_factor(ada.id, at(15), &[])
        .await
        .unwrap();
    let before = given_skip(store, ada.id, 1).await;
    assert_eq!(delete().await, Ok(FactorRemoval::Removed));
    assert_eq!(store.find_totp(ada.id).await, Ok(None));
    assert_eq!(store.has_passkey_factor(ada.id).await, Ok(true));
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(3));
    assert_skips_ended(store, ada.id, 1, before).await;
    assert_eq!(delete().await, Ok(FactorRemoval::NotFound));

    // A pending factor is not a factor of the user.
    let bob = given_user(store, 2).await;
    store
        .enable_passkey_factor(bob.id, at(15), &[])
        .await
        .unwrap();
    let pending_totp = pending(bob.id, 4, 20);
    assert_eq!(store.write_pending_totp(&pending_totp).await, Ok(true));
    let deleted = store.delete_totp_if_passkey_factor(bob.id).await;
    assert_eq!(deleted, Ok(FactorRemoval::NotFound));
    assert!(store.find_totp(bob.id).await.unwrap().is_some());

    let eve = given_user(store, 3).await;
    given_active(store, eve.id, 20).await;
    store
        .enable_passkey_factor(eve.id, at(15), &[])
        .await
        .unwrap();
    case.mark_user_deleted(eve.id, at(16)).await;
    let deleted = store.delete_totp_if_passkey_factor(eve.id).await;
    assert_eq!(deleted, Ok(FactorRemoval::NotFound));
    assert_eq!(store.restore_user(eve.id).await, Ok(true));
    assert!(store.find_totp(eve.id).await.unwrap().is_some());
}

/// PKY-12, TFA-8: the conditional deletion of the choice needs the choice and an active TOTP
/// factor. The codes stay, and the call ends the skips. A deleted user has no choice (STO-19).
pub async fn pky_12_tfa_8_disable_passkey_factor_if_totp_needs_an_active_totp_factor<
    S: ConformanceStore,
>(
    case: S,
) where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    let disable = || store.disable_passkey_factor_if_totp(ada.id);
    assert_eq!(disable().await, Ok(FactorRemoval::NotFound));
    store
        .enable_passkey_factor(ada.id, at(5), &codes(1, 3))
        .await
        .unwrap();
    assert_eq!(disable().await, Ok(FactorRemoval::LastFactor));
    assert_eq!(store.has_passkey_factor(ada.id).await, Ok(true));
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(3));
    // A pending factor is not a factor of the user.
    let pending_totp = pending(ada.id, 4, 20);
    assert_eq!(store.write_pending_totp(&pending_totp).await, Ok(true));
    assert_eq!(disable().await, Ok(FactorRemoval::LastFactor));
    assert_eq!(store.has_passkey_factor(ada.id).await, Ok(true));

    let bob = given_user(store, 2).await;
    given_active(store, bob.id, 20).await;
    store
        .enable_passkey_factor(bob.id, at(15), &[])
        .await
        .unwrap();
    let before = given_skip(store, bob.id, 11).await;
    let disabled = store.disable_passkey_factor_if_totp(bob.id).await;
    assert_eq!(disabled, Ok(FactorRemoval::Removed));
    assert_eq!(store.has_passkey_factor(bob.id).await, Ok(false));
    assert_eq!(store.count_recovery_codes(bob.id).await, Ok(3));
    assert!(store.find_totp(bob.id).await.unwrap().is_some());
    assert_skips_ended(store, bob.id, 11, before).await;
    let again = store.disable_passkey_factor_if_totp(bob.id).await;
    assert_eq!(again, Ok(FactorRemoval::NotFound));

    let eve = given_user(store, 3).await;
    given_active(store, eve.id, 40).await;
    store
        .enable_passkey_factor(eve.id, at(15), &[])
        .await
        .unwrap();
    case.mark_user_deleted(eve.id, at(16)).await;
    let disabled = store.disable_passkey_factor_if_totp(eve.id).await;
    assert_eq!(disabled, Ok(FactorRemoval::NotFound));
    assert_eq!(store.restore_user(eve.id).await, Ok(true));
    assert_eq!(store.has_passkey_factor(eve.id).await, Ok(true));
}

/// PKY-12, TFA-8: of the two conditional removals at the same time, one removes its factor. The
/// other one sees the last factor. Thus the user keeps one second factor.
pub async fn pky_12_tfa_8_concurrent_removals_of_the_two_factors_leave_one<S: ConformanceStore>(
    case: S,
) where
    S::Store: TwoFactorStore,
{
    let store = case.store();
    let ada = given_user(store, 1).await;
    given_active(store, ada.id, 1).await;
    store
        .enable_passkey_factor(ada.id, at(15), &[])
        .await
        .unwrap();
    let results = join_all(vec![
        store.delete_totp_if_passkey_factor(ada.id),
        store.disable_passkey_factor_if_totp(ada.id),
    ])
    .await;
    let results: Vec<_> = results.into_iter().map(Result::unwrap).collect();
    let removed = results.iter().filter(|r| **r == FactorRemoval::Removed);
    assert_eq!(removed.count(), 1, "{results:?}");
    assert!(results.contains(&FactorRemoval::LastFactor), "{results:?}");
    let totp = store.find_totp(ada.id).await.unwrap().is_some();
    let choice = store.has_passkey_factor(ada.id).await.unwrap();
    assert!(totp != choice, "{totp} {choice}");
    assert_eq!(store.count_recovery_codes(ada.id).await, Ok(3));
}
