//! The two-factor cases of the conformance suite on D1 (QA-3), with no change of a case.

use pqauth_core::user::{User, UserStore as _};
use pqauth_crypto::mac::Tag;
use pqauth_crypto::seal::Sealed;
use pqauth_store_d1::D1Store;
use pqauth_two_factor::store::{
    NewRecoveryCode, StoredTotp, TotpAlgorithm, TotpStatus, TwoFactorStore as _,
};
use pqauth_types::{EnrollmentId, RecoveryCodeId, Timestamp, UserId};
use worker::D1Database;

use crate::applied::migrate;
use crate::check::{Check, equal};
use crate::database::message;
use crate::kernel::cases;
use crate::races::race_of;
use crate::seed::NOW;
use crate::serve::{Context, database};

cases! { qa_3_d1_runs_each_case_of_the_two_factor_suite, TWO_FACTOR_CASES;
    tfa_3_write_pending_totp_then_find_gives_the_same_row,
    tfa_3_write_pending_totp_replaces_only_a_pending_factor,
    tfa_3_activate_totp_needs_a_pending_factor_that_did_not_expire,
    tfa_3_accept_totp_step_refuses_a_used_or_earlier_step,
    tfa_3_activate_and_accept_need_the_examined_enrollment,
    cry_3_activate_and_accept_write_the_sealed_secret_of_the_row,
    cry_3_accept_totp_step_keeps_a_secret_under_a_newer_key_version,
    cry_3_count_totp_with_key_version_counts_the_rows_of_the_version,
    cry_3_count_recovery_codes_with_key_version_counts_the_unused_codes_of_the_version,
    tfa_3_concurrent_accepts_of_one_step_give_one_success,
    tfa_4_use_recovery_code_uses_a_code_one_time,
    tfa_4_concurrent_uses_of_one_code_give_one_success,
    tfa_4_replace_recovery_codes_replaces_the_set_of_an_active_factor,
    tfa_4_each_write_of_the_codes_stores_each_column_of_each_code,
    tfa_4_an_empty_set_of_codes_writes_no_row,
    sto_3_a_set_with_a_duplicate_code_writes_nothing,
    tfa_4_concurrent_replacements_leave_one_set,
    tfa_8_delete_totp_deletes_the_factor_and_the_codes_of_the_user,
    tfa_8_delete_enrollment_deletes_only_the_active_factor_of_the_enrollment,
    sto_19_the_two_factor_rows_of_a_deleted_user_do_not_operate,
    sto_14_deleting_the_principal_deletes_the_two_factor_rows,
    sto_19_count_purge_counts_the_two_factor_rows,
    tfa_5_each_change_of_a_factor_ends_the_skips_of_the_user,
    tfa_5_a_call_that_changes_no_factor_keeps_the_skips,
    tfa_4_remove_factors_deletes_the_factors_and_ends_the_sign_ins_and_the_skips,
    tfa_4_remove_factors_with_no_active_factor_ends_no_sign_in,
    sto_19_remove_factors_refuses_a_deleted_and_an_unknown_user,
    tfa_3_import_totp_writes_an_active_factor_one_time,
    tfa_3_import_totp_that_fails_writes_nothing,
    tfa_3_concurrent_imports_give_one_success,
    pky_12_enable_passkey_factor_writes_the_choice_and_the_codes,
    pky_12_enable_passkey_factor_keeps_the_codes_of_an_active_totp_factor,
    pky_12_concurrent_enables_give_one_choice_and_one_set,
    pky_12_disable_passkey_factor_deletes_the_choice_and_the_last_codes,
    pky_12_the_codes_stay_while_the_user_has_one_of_the_two_factors,
    pky_12_replace_recovery_codes_accepts_the_choice,
    pky_12_remove_factors_removes_the_choice_and_the_totp_factor,
    pky_12_sto_19_the_choice_of_a_deleted_user_does_not_operate,
    pky_12_sto_19_count_purge_counts_the_choice_and_the_purge_deletes_it,
    pky_12_tfa_8_delete_totp_if_passkey_factor_needs_the_choice,
    pky_12_tfa_8_disable_passkey_factor_if_totp_needs_an_active_totp_factor,
    pky_12_tfa_8_concurrent_removals_of_the_two_factors_leave_one,
}

fn now() -> Check<Timestamp> {
    Timestamp::from_unix_micros(NOW).map_err(|error| format!("{error:?}"))
}

fn user() -> Check<UserId> {
    UserId::new(now()?, [1; 10]).map_err(|error| format!("{error:?}"))
}

/// One request that uses the recovery code 3 of the user.
pub(crate) async fn use_code(db: D1Database) -> Check<String> {
    let mac = Tag::new(1, [3; 32]);
    let found = D1Store::new(db)
        .use_recovery_code(user()?, &mac, now()?)
        .await;
    Ok(format!("{found:?}"))
}

pub(crate) async fn tfa_4_one_of_two_uses_of_a_code_at_the_same_time_gets_it(
    context: Context,
) -> Check {
    migrate(&context.db).await?;
    let store = D1Store::new(database(&context.env, context.index).map_err(message)?);
    let (user, now) = (user()?, now()?);
    let row = User {
        id: user,
        email: None,
        email_verified_at: None,
        name: None,
    };
    equal(&store.create_user(&row, now).await, &Ok(()))?;
    let text = |error| format!("{error:?}");
    let totp = StoredTotp {
        user_id: user,
        enrollment: EnrollmentId::new(now, [2; 10]).map_err(text)?,
        secret: Sealed::from_bytes(&[1, 1, 0, 0, 0, 7, 9, 9]),
        algorithm: TotpAlgorithm::Sha256,
        status: TotpStatus::Active,
        last_step: None,
        created_at: now,
        confirmed_at: Some(now),
    };
    let mut codes = Vec::new();
    for n in [3, 4] {
        codes.push(NewRecoveryCode {
            id: RecoveryCodeId::new(now, [n; 10]).map_err(text)?,
            mac: Tag::new(1, [n; 32]),
            created_at: now,
        });
    }
    equal(&store.import_totp(&totp, &codes).await, &Ok(true))?;
    let found = race_of(&context, "use_code", 2).await?;
    equal(&found.join(" "), &"Ok(None) Ok(Some(1))".to_owned())?;
    equal(&store.count_recovery_codes(user).await, &Ok(1))
}
