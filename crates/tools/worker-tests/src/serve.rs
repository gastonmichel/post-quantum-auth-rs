//! The routes of the test Worker, and the list of its tests.

use std::cell::RefCell;
use std::fmt::Display;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;

use serde_json::json;
use worker::{D1Database, Env, Request, Response, Result, event};

use crate::access::{BINDING, HEADER, permitted};
use crate::check::Check;
use crate::database::{clean, message};
use crate::{
    admin, api_keys, applied, batches, counter_cases, credential_cases, credential_races, facts,
    kernel_cases, kernel_races, lists, oauth_client, oauth_provider, passwordless, races, service,
    tokens, two_factor,
};

/// What each test gets.
pub(crate) struct Context {
    pub(crate) env: Env,
    /// The number of the test. The local binding of its database is `DB_<index>`.
    pub(crate) index: usize,
    pub(crate) db: D1Database,
    /// The lines that the output must show.
    notes: Rc<RefCell<Vec<String>>>,
}

impl Context {
    /// Adds a line to the output of the test. The line is also there if the test fails.
    pub(crate) fn note(&self, text: String) {
        self.notes.borrow_mut().push(text);
    }

    /// The secret of the run.
    pub(crate) fn secret(&self) -> Check<String> {
        let secret = self.env.secret(BINDING).map_err(message)?;
        Ok(secret.to_string())
    }
}

type Run = fn(Context) -> Pin<Box<dyn Future<Output = Check>>>;

/// Makes the list of the tests. A test that is not in the list gives a `dead_code` warning, and
/// the clippy job refuses it.
macro_rules! tests {
    ($($module:ident { $($name:ident),* $(,)? })*) => {
        &[$($((stringify!($name), |context| Box::pin($module::$name(context)))),*),*]
    };
}

const TESTS: &[(&str, Run)] = tests! {
    facts {
        sto_13_d1_accepts_a_strict_table,
        sto_13_a_strict_table_refuses_an_incorrect_type,
        sto_13_a_boolean_is_the_integer_0_or_1,
        sto_13_d1_refuses_the_value_undefined,
        sto_13_a_statement_has_a_maximum_of_100_parameters,
        sto_13_an_integer_up_to_2_53_is_exact_in_the_two_directions,
        sto_13_d1_refuses_a_bigint_parameter,
        sto_13_an_integer_above_2_53_changes_on_a_read_with_no_error,
        sto_13_an_integer_above_2_53_is_exact_as_text,
        sto_13_a_blob_comes_back_as_an_array_of_numbers,
        sto_13_a_blob_binds_from_three_javascript_types,
        sto_14_foreign_keys_are_on_and_stay_on,
        sto_14_a_cascade_deletes_the_children,
        sto_13_returning_gives_the_changed_rows,
        sto_13_a_batch_gives_the_count_of_each_statement,
        sto_13_the_count_of_d1_contains_the_rows_of_a_cascade,
        sto_3_a_constraint_error_rolls_the_full_batch_back,
        sto_3_a_batch_also_rolls_a_create_table_back,
        sto_13_the_error_names_the_constraint_but_not_the_statement,
        sto_13_the_local_runtime_accepts_a_batch_of_5000_statements,
        sto_13_d1_refuses_an_empty_batch,
        sto_3_d1_refuses_an_interactive_transaction,
        sto_18_a_row_of_a_batch_has_the_alias_as_its_key,
        sto_18_a_row_of_a_batch_loses_a_column_with_a_repeated_name,
    }
    applied {
        sto_17_d1_applies_each_migration_of_the_sqlite_store,
        sto_17_d1_refuses_no_statement_of_a_migration,
        sto_17_a_full_migration_file_can_be_one_statement,
        sto_7_a_record_that_fails_rolls_the_tables_of_the_migration_back,
        sto_18_d1_compiles_each_sql_file_of_the_sqlite_store,
    }
    batches {
        sto_3_create_user_is_one_batch,
        pwl_7_an_exchange_claims_the_code_one_time,
        pwl_7_an_exchange_with_no_valid_source_changes_nothing,
        sto_3_an_exchange_with_a_constraint_error_keeps_the_code_open,
        oap_7_an_approval_writes_the_consent_and_the_code,
        oap_7_an_approval_examines_the_consent,
        oap_7_an_approval_that_does_not_apply_changes_nothing,
        oap_7_an_approval_reads_the_consent_again_after_a_change,
        oap_7_an_approval_sees_a_removed_consent,
        oap_7_an_approval_sees_a_scope_that_a_different_approval_added,
        oap_7_an_approval_sees_a_consent_that_has_other_scopes,
        oap_7_an_approval_that_adds_no_scope_keeps_the_time_of_the_consent,
        oap_7_an_approval_reads_the_consent_again_after_each_of_seven_changes,
    }
    races {
        pwl_7_one_of_the_exchanges_at_the_same_time_gets_the_session,
        oap_7_one_of_the_approvals_at_the_same_time_gets_the_code,
        oap_7_approvals_at_the_same_time_write_one_consent,
        pwl_7_one_of_the_exchanges_in_a_durable_object_gets_the_session,
        sto_3_a_durable_object_rolls_back_when_rust_refuses,
    }
    lists {
        sto_3_a_list_with_no_false_guard_writes_each_row,
        sto_3_a_false_guard_for_a_row_gives_its_result_and_changes_no_row,
        sto_3_a_false_guard_for_a_change_gives_its_result_and_changes_no_row,
        sto_3_an_error_of_the_database_in_a_list_changes_no_row,
        sto_3_an_empty_list_gives_no_error_and_sends_no_batch,
        sto_4_a_value_of_each_type_binds_and_reads_back,
        sto_4_the_store_writes_no_integer_that_is_not_exact,
        sto_4_an_integer_that_is_not_exact_is_an_invalid_row,
    }
    kernel_cases {
        qa_3_d1_runs_each_case_of_the_kernel_suite,
        arc_13_create_user_then_find_user_gives_the_same_user,
        arc_13_create_user_refuses_a_second_user_with_the_same_identifier,
        arc_13_create_user_compares_the_lowercase_form_of_the_address,
        arc_13_two_users_with_no_address_can_exist,
        sto_18_a_user_with_null_columns_reads_back_with_none,
        sto_19_find_user_gives_none_for_a_deleted_user,
        sto_2_find_user_gives_none_for_an_unknown_user,
        crd_6_set_user_email_writes_the_address_and_revokes_the_user,
        crd_6_set_user_email_ends_each_open_reset_link_of_the_user,
        crd_6_set_user_email_marks_each_sign_in_challenge_of_the_user,
        crd_6_set_user_email_ends_each_open_verification_link_of_the_user,
        pwl_1_set_user_email_ends_each_email_sign_in_of_the_user,
        crd_6_set_user_email_gives_the_address_that_it_replaced,
        api_9_find_user_profile_gives_the_user_and_its_image,
        api_9_update_user_profile_changes_only_the_given_fields,
        sto_19_update_user_profile_writes_nothing_for_a_deleted_user,
        plt_2_change_user_profile_tells_the_fields_that_changed,
        sto_15_find_session_gives_the_session_and_its_user,
        sto_18_a_session_with_null_columns_reads_back_with_none,
        ses_2_find_session_gives_none_at_the_idle_limit,
        ses_2_find_session_gives_none_at_the_absolute_limit,
        sto_19_find_session_gives_none_for_a_deleted_user,
        ses_1_find_session_gives_none_for_an_unknown_digest,
        sto_14_create_session_refuses_an_unknown_user,
        sto_3_a_session_with_a_duplicate_digest_or_identifier_writes_nothing,
        ses_2_touch_session_writes_only_when_last_seen_at_is_before_the_limit,
        ses_3_rotate_session_replaces_the_digest_and_applies_the_rotation,
        ses_3_rotate_session_with_a_wrong_digest_writes_nothing,
        ses_3_rotate_session_without_a_method_keeps_the_methods,
        ses_5_find_session_by_id_gives_the_live_session_and_its_digest,
        ses_5_find_session_by_id_gives_none_for_a_session_that_ended,
        sto_3_rotate_session_to_a_digest_that_exists_is_refused,
        arc_6_rotate_session_with_a_wrong_digest_to_a_digest_that_exists_gives_false,
        sto_11_a_repeated_method_updates_its_row_and_adds_no_row,
        sto_15_list_sessions_gives_the_live_sessions_of_the_user_with_their_methods,
        sto_19_list_sessions_gives_nothing_for_a_deleted_user,
        sto_2_delete_session_deletes_only_a_session_of_the_user,
        sto_2_delete_sessions_deletes_each_session_of_the_user_but_not_the_exception,
        sto_14_deleting_a_session_deletes_its_methods,
        sto_12_create_pending_sign_in_then_find_gives_both_rows,
        sto_18_a_challenge_with_null_columns_reads_back_with_none,
        sto_12_find_pending_sign_in_gives_none_for_a_challenge_with_no_flow_row,
        sto_3_a_duplicate_challenge_writes_nothing,
        sto_3_a_challenge_with_a_secret_digest_that_exists_writes_nothing,
        sto_14_a_challenge_for_an_unknown_user_is_refused,
        sto_14_a_pending_sign_in_with_an_unknown_device_is_refused,
        sto_19_a_challenge_of_a_deleted_user_is_not_found_and_cannot_be_claimed,
        sto_19_count_failure_counts_nothing_for_a_challenge_of_a_deleted_user,
        arc_6_exactly_one_of_n_concurrent_claims_wins,
        arc_6_a_claim_fails_at_the_expiry_and_after_a_claim,
        tfa_1_the_factor_kinds_of_a_pending_sign_in_come_back_as_stored,
        ses_11_expire_challenge_ends_the_challenge_one_time,
        ses_11_deny_challenge_keeps_the_first_mark_and_consumes_the_challenge,
        ses_11_deny_sign_ins_marks_each_sign_in_challenge_of_the_user,
        ses_11_deny_sign_ins_marks_a_claimed_challenge_after_its_expiry,
        ses_12_a_provider_sign_in_challenge_comes_back_as_stored,
        ses_12_the_identity_of_a_pending_sign_in_comes_back_as_stored,
        ses_12_deny_email_sign_ins_also_marks_the_provider_sign_ins_of_the_user,
        tfa_8_an_enrollment_challenge_comes_back_as_stored,
        tfa_8_ses_11_deny_email_sign_ins_also_marks_the_enrollments_of_the_user,
        ses_11_replace_challenge_leaves_one_open_challenge_of_the_user_and_purpose,
        cry_7_concurrent_failures_never_count_too_low_and_stop_at_the_limit,
        cry_7_count_failure_stops_after_a_claim_and_at_the_expiry,
        ses_10_create_device_then_find_device_gives_the_same_device,
        sto_18_a_device_with_null_columns_reads_back_with_none,
        ses_11_find_device_gives_none_at_the_expiry_and_for_a_different_user,
        sto_14_create_device_refuses_an_unknown_user_and_a_duplicate_digest,
        ses_11_touch_device_writes_the_time_the_expiry_and_the_address,
        ses_11_list_devices_gives_the_devices_of_the_user_that_do_not_expire,
        ses_10_delete_device_deletes_only_a_device_of_the_user,
        ses_11_delete_devices_deletes_each_device_of_the_user_only,
        ses_10_deleting_a_device_deletes_its_pending_sign_ins,
        tfa_5_set_device_skip_needs_the_completed_sign_in_of_the_user,
        tfa_5_set_device_skip_refuses_a_denied_sign_in,
        tfa_5_set_device_skip_refuses_a_sign_in_whose_pending_row_is_gone,
        tfa_5_set_device_skip_refuses_a_device_that_is_not_the_device_of_the_sign_in,
        tfa_5_clear_device_skip_clears_only_the_skip_of_a_device_of_the_user,
        sto_20_create_user_writes_a_principal_of_the_kind_user_with_the_same_identifier,
        sto_3_a_user_with_a_duplicate_address_writes_no_principal,
        sto_20_the_store_refuses_a_user_row_whose_principal_has_a_different_kind,
        sto_20_deleting_the_principal_deletes_the_user_and_each_row_that_it_owns,
        sto_19_delete_user_marks_the_user_deleted_and_deletes_its_sessions_and_devices,
        sto_19_restore_user_brings_back_a_deleted_user_and_its_owned_rows,
        sto_19_purge_user_deletes_only_a_deleted_user_and_each_row_that_it_owns,
        sto_19_a_session_for_a_deleted_user_is_not_written,
        sto_19_a_known_device_for_a_deleted_user_is_not_written,
        sto_9_delete_expired_sessions_deletes_at_most_the_limit_and_no_live_session,
        sto_9_delete_expired_challenges_deletes_at_most_the_limit_and_no_open_challenge,
        sto_9_delete_expired_counters_deletes_at_most_the_limit_and_no_counter_in_its_window,
        sto_9_list_deleted_users_gives_at_most_the_limit_after_the_cursor,
        sto_9_purge_deleted_user_deletes_only_a_user_deleted_before_the_time,
    }
    kernel_races {
        arc_6_one_of_the_claims_at_the_same_time_wins,
        ses_3_one_of_the_rotations_at_the_same_time_writes_its_digest_and_its_method,
        sto_3_one_of_the_users_with_one_address_at_the_same_time_is_written,
        plt_2_one_of_the_equal_changes_at_the_same_time_tells_the_field,
        crd_6_each_change_of_the_address_at_the_same_time_gives_a_different_old_address,
        sto_19_no_session_stays_when_a_delete_and_sign_ins_occur_at_the_same_time,
        sto_19_one_of_the_deletes_at_the_same_time_marks_the_user,
        api_9_a_change_with_equal_values_keeps_the_time_of_the_last_change,
    }
    counter_cases {
        qa_3_d1_runs_each_case_of_the_counter_suite,
        sto_8_increment_counts_in_the_window_and_gives_the_time_that_remains,
        sto_8_concurrent_increments_give_each_count_one_time,
        sto_8_a_value_stays_until_it_expires_and_delete_removes_it,
        sto_8_a_selected_write_deletes_a_maximum_of_100_expired_rows,
    }
    credential_cases {
        qa_3_d1_runs_each_case_of_the_credential_suite,
        crd_1_create_pending_sign_up_then_find_gives_both_rows,
        sto_18_a_pending_sign_up_with_null_columns_reads_back_with_none,
        sto_3_a_pending_sign_up_with_a_duplicate_secret_digest_writes_nothing,
        crd_4_expire_pending_sign_ups_ends_the_challenges_of_the_address_only,
        crd_4_replace_pending_sign_up_leaves_only_the_newest_token_of_the_address_active,
        crd_4_concurrent_replacements_of_one_address_leave_one_active_token,
        crd_4_find_newest_pending_sign_up_gives_the_row_of_the_last_replacement,
        crd_4_renew_pending_sign_up_replaces_only_the_newest_open_sign_up,
        crd_4_renew_pending_sign_up_writes_nothing_when_an_account_has_the_address,
        crd_4_renew_verification_link_needs_the_same_address_that_is_not_verified,
        crd_1_find_user_by_email_compares_the_lowercase_form,
        sto_19_find_user_by_email_gives_none_for_a_deleted_user,
        sto_3_create_user_with_password_writes_the_user_and_its_password,
        sto_18_a_password_with_null_columns_reads_back_with_none,
        sto_3_a_user_with_password_and_a_duplicate_address_writes_nothing,
        sto_19_find_password_gives_none_for_a_deleted_user,
        cry_3_count_passwords_with_pepper_version_counts_the_rows_of_the_version,
        sto_14_deleting_the_principal_deletes_the_password,
        crd_6_create_password_writes_only_a_first_password,
        ses_11_require_password_reset_keeps_the_first_mark,
        cry_9_rehash_password_replaces_only_the_expected_hash,
        crd_5_find_user_challenge_gives_the_challenge_of_a_live_user,
        crd_4_mark_email_verified_keeps_an_earlier_time,
        ses_11_mark_email_verified_gives_false_when_it_changes_no_row,
        crd_5_replace_password_replaces_the_row_of_the_user,
        crd_6_replace_unchanged_password_needs_the_hash_that_the_flow_read,
        crd_5_complete_password_reset_claims_the_link_and_revokes_the_user,
        crd_5_complete_password_reset_writes_a_first_password,
        ses_11_each_batch_with_a_deny_marks_a_claimed_challenge_after_its_expiry,
        crd_5_a_complete_password_reset_that_fails_writes_no_row,
        crd_6_complete_password_change_writes_the_password_and_revokes_the_other_sessions,
        crd_6_complete_first_password_writes_the_password_and_revokes_the_other_sessions,
        crd_5_replace_user_challenge_leaves_one_open_challenge_of_the_user_and_purpose,
        crd_5_end_reset_links_ends_the_reset_links_of_the_user_only,
        crd_5_complete_password_reset_ends_each_other_reset_link_of_the_user,
        adm_4_complete_password_reset_verifies_the_address,
        adm_4_complete_first_password_ends_each_open_reset_link_of_the_user,
        crd_1_find_deleted_user_by_email_gives_only_a_deleted_user,
        crd_6_create_email_change_then_find_gives_the_change_from_each_link,
        crd_6_answer_email_change_applies_the_change_after_both_links,
        crd_6_answer_email_change_with_a_taken_address_writes_no_row,
        crd_6_cancel_email_change_ends_the_two_links_of_the_user_only,
        crd_6_answer_email_change_ends_each_open_reset_link_of_the_user,
        crd_6_answer_email_change_marks_each_sign_in_challenge_of_the_user,
        crd_6_answer_email_change_ends_each_open_verification_link_of_the_user,
        pwl_1_answer_email_change_ends_each_email_sign_in_of_the_user,
        pwl_1_a_password_change_ends_each_email_sign_in_of_the_user,
        sto_19_count_purge_counts_the_rows_of_each_table_for_a_deleted_user_only,
        qa_3_d1_runs_each_case_of_the_handoff_password_suite,
        pwl_7_a_password_change_closes_the_code_of_the_kept_session,
        pwl_7_a_first_password_closes_the_code_of_the_kept_session,
        pwl_7_a_password_reset_closes_the_code_of_the_user,
        ses_5_each_password_batch_ends_the_step_up_link,
        tfa_6_each_password_batch_ends_the_step_up_code,
    }
    credential_races {
        crd_5_one_of_the_resets_with_one_link_at_the_same_time_writes_its_password,
        crd_6_one_of_the_password_changes_at_the_same_time_writes_its_password,
        crd_6_one_of_the_first_passwords_at_the_same_time_is_written,
        cry_9_one_of_the_rehashes_at_the_same_time_writes_its_hash,
        crd_4_one_of_the_renewals_of_a_sign_up_at_the_same_time_replaces_it,
        crd_4_no_verification_link_is_written_after_a_verification_at_the_same_time,
        crd_4_each_verification_link_is_written_before_a_verification_at_the_same_time,
        crd_4_a_renewal_after_the_verification_of_the_address_changes_no_row,
        crd_6_one_of_the_answers_with_one_link_of_two_at_the_same_time_claims_it,
        crd_6_one_of_the_answers_with_the_only_link_at_the_same_time_applies_the_change,
        crd_6_one_of_the_two_links_at_the_same_time_waits_and_the_other_applies_the_change,
        sto_3_an_answer_reads_again_after_an_answer_with_the_other_link,
        sto_3_an_answer_reads_again_after_a_change_of_the_session_of_the_change,
        sto_3_an_answer_reads_again_after_a_change_of_the_current_address,
        sto_3_an_answer_reads_again_after_a_change_of_the_new_address,
        sto_19_an_answer_gives_replaced_after_the_deletion_of_the_user,
        crd_6_an_answer_gives_replaced_after_a_cancellation_or_a_new_change,
        crd_6_an_answer_gives_replaced_when_the_change_belongs_to_a_different_user,
        crd_6_an_answer_applies_a_change_with_no_session_and_no_current_address,
    }
    two_factor {
        qa_3_d1_runs_each_case_of_the_two_factor_suite,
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
        tfa_4_one_of_two_uses_of_a_code_at_the_same_time_gets_it,
    }
    tokens {
        qa_3_d1_runs_each_case_of_the_tokens_suite,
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
        cry_4_one_of_the_first_keys_at_the_same_time_is_written,
        tok_2_one_of_the_servers_that_rotate_at_the_same_time_makes_the_next_key,
        tok_2_one_of_the_activations_at_the_same_time_writes_its_times,
        tok_2_activations_and_a_revocation_at_the_same_time_give_the_correct_answers,
        tok_2_one_of_the_revocations_at_the_same_time_writes_its_time,
        cry_3_one_of_the_new_seals_at_the_same_time_is_written,
        cry_4_one_of_the_cleanups_at_the_same_time_counts_the_key,
    }
    api_keys {
        qa_3_d1_runs_each_case_of_the_api_keys_suite,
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
        aky_1_creations_at_the_same_time_stop_at_the_maximum_count,
        sto_19_creations_and_the_deletion_of_the_owner_give_the_correct_answers,
        aky_1_one_of_the_changes_that_end_the_key_at_the_same_time_is_written,
        aky_1_changes_of_the_scopes_at_the_same_time_leave_the_scopes_of_one_change,
        aky_1_changes_and_a_deletion_of_a_key_at_the_same_time_leave_no_row,
        aky_1_one_of_the_deletions_at_the_same_time_deletes_the_key,
        aky_1_one_of_the_uses_at_the_same_time_writes_the_last_use,
        arc_6_one_of_the_claims_of_a_notice_at_the_same_time_wins,
        sto_9_the_cleanups_at_the_same_time_count_each_expired_key_one_time,
    }
    oauth_client {
        qa_3_d1_runs_each_case_of_the_oauth_client_suite,
        oac_1_create_flow_then_find_flow_gives_both_rows,
        sto_3_a_flow_that_breaks_a_constraint_writes_nothing,
        oac_5_a_link_flow_goes_away_with_its_session,
        ses_5_a_step_up_flow_has_its_session_and_goes_away_with_it,
        oac_1_exactly_one_of_n_concurrent_callbacks_claims_a_flow,
        oac_5_create_user_with_identity_then_find_gives_the_same_rows,
        oac_5_an_identity_is_unique_on_provider_and_subject,
        oac_5_concurrent_sign_ups_of_one_subject_write_one_identity,
        oac_5_link_identity_needs_the_session_of_the_user,
        oac_5_link_identity_needs_the_verified_address_of_the_user,
        oac_5_link_identity_refuses_the_verified_address_of_a_different_user,
        oac_5_a_link_of_an_identity_that_exists_is_a_constraint_error,
        oac_6_update_identity_replaces_the_address_the_tokens_and_the_scopes,
        oac_5_list_identities_gives_the_first_linked_identity_first,
        oac_5_delete_identity_deletes_one_identity_of_the_user,
        oac_5_delete_identity_needs_the_other_identity,
        oac_5_two_concurrent_deletes_leave_one_identity,
        oac_6_claim_refresh_gives_one_claim_until_its_end,
        oac_6_release_refresh_ends_only_the_claim_of_its_caller,
        oac_6_finish_refresh_never_replaces_newer_tokens,
        oac_6_a_sign_in_during_a_refresh_keeps_its_tokens,
        cry_3_count_sealed_with_key_version_counts_the_identities_and_the_flows,
        oac_6_delete_user_erases_the_tokens_and_hides_the_identities,
        oac_5_the_finds_by_address_tell_a_live_user_from_a_deleted_user,
        sto_14_deleting_the_principal_deletes_the_identities,
        sto_19_count_purge_counts_the_rows_of_the_provider_sign_in,
        sto_9_the_cleanup_deletes_the_flow_of_an_expired_challenge,
        oac_6_one_of_the_claims_of_a_refresh_at_the_same_time_wins,
        oac_6_one_of_the_refreshes_at_the_same_time_writes_its_tokens_and_its_scopes,
        oac_6_a_sign_in_keeps_its_tokens_when_refreshes_occur_at_the_same_time,
        sto_19_no_sign_in_writes_the_identity_of_a_user_that_a_call_deleted_at_the_same_time,
        oac_5_one_of_the_unlinks_of_the_two_last_identities_at_the_same_time_wins,
        oac_5_no_link_is_written_after_a_call_deleted_its_session_at_the_same_time,
        oac_5_no_link_is_written_after_a_call_changed_the_address_at_the_same_time,
        oac_5_one_of_the_links_of_one_subject_to_two_users_at_the_same_time_is_written,
        oac_5_one_of_the_sign_ups_of_one_subject_at_the_same_time_is_written,
    }
    oauth_provider {
        qa_3_d1_runs_each_case_of_the_oauth_provider_suite,
        oap_11_create_client_then_find_client_gives_the_same_client,
        sto_18_a_client_and_a_resource_with_null_columns_read_back_with_none,
        oap_11_create_client_refuses_a_duplicate_and_writes_nothing,
        oap_11_create_client_with_an_unknown_resource_writes_nothing,
        oap_11_a_client_and_a_resource_with_the_longest_values_read_back_the_same,
        api_8_list_clients_gives_each_client_one_time_across_pages,
        oap_11_update_client_replaces_each_value_and_each_list,
        oap_11_update_client_with_a_stale_read_writes_nothing,
        oap_11_update_client_compares_each_column_and_each_entry,
        oap_11_update_client_with_an_unknown_resource_writes_nothing,
        oap_11_update_client_after_the_removal_of_its_resource_gives_stale,
        oap_11_update_client_with_a_different_identifier_changes_only_the_seen_client,
        arc_6_exactly_one_of_n_concurrent_updates_of_a_client_wins,
        oap_11_rotate_client_secret_replaces_the_secret,
        oap_11_rotate_client_secret_refuses_a_stale_read_and_a_public_client,
        oap_11_rotate_client_secret_refuses_the_digest_of_a_different_client,
        arc_6_exactly_one_of_n_concurrent_rotations_wins,
        oap_11_an_update_of_a_client_keeps_its_secret,
        sto_14_delete_client_deletes_each_child_row_and_keeps_the_other_clients,
        oap_11_create_resource_then_find_resource_gives_the_same_resource,
        oap_11_two_resources_cannot_have_the_same_identifier,
        api_8_list_resources_gives_each_resource_one_time_across_pages,
        oap_11_update_resource_replaces_each_value_and_the_scopes,
        oap_11_update_resource_with_a_stale_read_writes_nothing,
        oap_11_update_resource_compares_each_column_and_each_scope,
        oap_11_update_resource_with_a_different_identifier_changes_only_the_seen_resource,
        arc_6_exactly_one_of_n_concurrent_updates_of_a_resource_wins,
        sto_14_delete_resource_deletes_its_scopes_and_its_link_to_each_client,
        oap_11_a_concurrent_removal_of_a_resource_leaves_no_link_to_it,
        oap_7_create_authorization_request_then_find_gives_the_same_request,
        oap_7_a_request_with_an_unknown_client_or_resource_writes_nothing,
        oap_7_a_consumed_request_reads_back_until_the_cleanup,
        oap_7_the_cleanup_deletes_the_request_and_the_code_of_a_challenge,
        oap_7_the_purge_of_a_user_deletes_the_codes_of_its_challenges,
        oap_11_find_resource_by_identifier_compares_the_exact_text,
        oap_7_approve_request_consumes_the_request_and_writes_the_code,
        oap_7_approve_request_writes_one_consent_and_adds_scopes_to_it,
        oap_7_approve_request_examines_the_consent_again,
        oap_7_approve_request_examines_the_consent_of_a_code_with_no_scope,
        oap_7_approve_request_uses_only_the_consent_of_its_user_client_and_resource,
        oap_7_approve_request_gives_no_code_at_the_absolute_limit_of_the_session,
        oap_7_approve_request_gives_no_code_if_the_request_or_the_session_is_gone,
        oap_7_approve_request_with_a_stale_client_or_resource_writes_nothing,
        arc_6_exactly_one_of_n_concurrent_approvals_of_a_request_wins,
        oap_7_concurrent_decisions_give_one_consent_with_all_the_scopes,
        oap_7_a_code_is_gone_with_its_session_and_the_consent_stays,
        api_8_list_consents_gives_each_consent_of_the_user_one_time_across_pages,
        oap_7_delete_consent_deletes_the_open_codes_of_the_same_resource,
        sto_14_delete_consent_keeps_the_challenge_of_a_code_whose_session_ended,
        sto_19_delete_consent_finds_no_consent_of_a_deleted_user,
        sto_14_delete_client_and_delete_resource_delete_the_authorizations,
        sto_19_count_purge_counts_the_codes_and_the_consents_of_the_user,
        oap_12_exchange_code_writes_the_grant_and_its_tokens,
        oap_12_exchange_code_with_a_changed_row_writes_nothing,
        oap_12_exchange_code_needs_a_live_session_and_user,
        sto_19_an_exchange_needs_the_live_user_of_the_grant,
        oap_12_a_duplicate_token_digest_writes_nothing,
        arc_6_exactly_one_of_n_concurrent_exchanges_of_a_code_wins,
        oap_2_refresh_grant_rotates_the_token,
        oap_12_refresh_grant_refuses_an_expired_token,
        oap_2_refresh_grant_accepts_one_repeated_request,
        oap_2_refresh_grant_refuses_a_repeated_request_with_an_expired_successor,
        arc_6_exactly_one_of_n_concurrent_uses_of_a_refresh_token_wins,
        oap_12_refresh_grant_with_a_changed_row_writes_nothing,
        oap_7_delete_consent_deletes_the_grants_of_the_same_resource,
        oap_7_a_grant_with_no_scope_needs_its_consent,
        oap_7_refresh_grant_needs_each_scope_of_the_grant_in_the_consent,
        oap_2_refresh_grant_refuses_a_repeated_request_with_a_token_of_a_different_grant,
        oap_7_delete_consent_keeps_the_grants_of_a_different_client,
        oap_12_create_client_token_writes_a_token_with_no_grant,
        oap_12_create_client_token_without_a_row_examines_the_parents,
        oap_13_each_token_keeps_the_time_of_its_creation,
        oap_13_delete_access_token_deletes_one_token_of_the_client,
        oap_13_find_user_profile_gives_the_columns_of_a_live_user,
        oap_13_a_change_of_the_profile_gives_the_time_of_the_change,
        oap_12_find_access_token_gives_only_a_token_that_operates,
        oap_12_a_grant_stops_with_its_session_and_with_its_user,
        oap_12_a_revocation_changes_only_its_grants,
        sto_14_delete_client_and_delete_resource_delete_the_grants,
        sto_9_the_cleanup_deletes_expired_tokens_and_ended_grants,
        cry_3_count_successor_key_version_counts_the_recent_uses,
        sto_19_count_purge_counts_the_grants_and_the_tokens_of_the_user,
        sto_14_a_revocation_finds_no_grant_of_an_ended_session,
        sto_14_count_successor_key_version_omits_an_ended_session,
        sto_14_the_cleanup_finds_no_row_of_an_ended_session,
        sto_14_count_purge_omits_the_grants_of_an_ended_session,
        sto_14_each_end_of_a_session_deletes_its_grants,
        sto_14_each_cascade_of_a_grant_leaves_no_token,
        sto_9_the_cleanup_deletes_the_tokens_that_expired_first,
        sto_9_the_cleanup_keeps_a_grant_that_is_newer_than_the_limit,
        oap_12_two_grants_cannot_have_the_same_code,
        oap_14_create_logout_request_then_find_gives_the_same_request,
        oap_14_a_logout_request_keeps_a_hint_of_an_ended_session,
        oap_14_confirm_logout_request_consumes_the_request_and_ends_the_session,
        oap_14_confirm_logout_request_of_a_closed_request_ends_no_session,
        oap_14_confirm_logout_request_of_a_deleted_client_ends_no_session,
        arc_6_exactly_one_of_n_concurrent_confirmations_of_a_logout_wins,
        sto_14_a_logout_request_is_gone_with_its_challenge_and_its_client,
        sto_19_a_purge_keeps_a_logout_request_with_no_session,
        oap_14_an_authorization_request_keeps_the_subject_of_its_hint,
        oap_11_one_of_the_updates_of_a_client_at_the_same_time_is_written,
        oap_11_one_of_the_rotations_of_a_secret_at_the_same_time_wins,
        oap_11_no_new_client_has_a_resource_that_a_call_deleted_at_the_same_time,
        oap_11_no_update_links_a_resource_that_a_call_deleted_at_the_same_time,
        oap_11_one_of_the_resources_with_one_identifier_at_the_same_time_is_written,
        oap_11_one_of_the_updates_of_a_resource_at_the_same_time_is_written,
        oap_7_one_of_the_approvals_of_one_request_at_the_same_time_writes_its_code,
        oap_7_approvals_of_different_requests_at_the_same_time_write_the_union_of_the_scopes,
        oap_7_one_of_the_approvals_with_equal_scopes_at_the_same_time_changes_the_consent,
        oap_7_each_scope_is_in_the_deleted_consent_or_in_the_new_consent,
        oap_7_no_code_stays_after_a_call_deleted_its_consent_at_the_same_time,
        oap_7_no_code_is_written_after_a_call_deleted_its_session_at_the_same_time,
        sto_19_no_code_is_written_after_a_call_deleted_its_user_at_the_same_time,
        oap_7_no_code_is_written_after_a_call_deleted_its_client_at_the_same_time,
        oap_12_one_of_the_exchanges_of_one_code_at_the_same_time_writes_its_grant,
        oap_12_no_grant_stays_after_a_call_deleted_its_session_at_the_same_time,
        oap_7_no_grant_stays_after_a_call_deleted_its_consent_at_the_same_time,
        oap_12_no_grant_stays_after_a_call_deleted_its_client_at_the_same_time,
        sto_19_no_grant_is_written_after_a_call_deleted_its_user_at_the_same_time,
        oap_2_one_of_the_uses_of_a_refresh_token_at_the_same_time_writes_its_successor,
        oap_2_one_of_the_repeated_requests_at_the_same_time_wins,
        oap_12_no_refresh_wins_after_a_call_revoked_the_grants_at_the_same_time,
        sto_19_no_refresh_wins_after_a_call_deleted_the_user_at_the_same_time,
        oap_12_one_of_the_revocations_of_one_grant_at_the_same_time_wins,
        oap_12_no_client_token_is_written_after_a_call_rotated_the_secret_at_the_same_time,
        oap_14_one_of_the_confirmations_of_one_logout_at_the_same_time_wins,
        oap_14_one_of_the_logouts_of_one_session_at_the_same_time_ends_it,
        oap_14_no_logout_is_confirmed_after_a_call_deleted_its_client_at_the_same_time,
    }
    passwordless {
        qa_3_d1_runs_each_case_of_the_passwordless_suite,
        pwl_1_replace_email_sign_in_then_find_gives_both_rows,
        sto_18_an_email_sign_in_with_null_columns_reads_back_with_none,
        pwl_1_find_email_sign_in_gives_none_for_a_challenge_with_no_flow_row,
        sto_3_an_email_sign_in_with_a_duplicate_secret_digest_writes_nothing,
        pwl_1_replace_email_sign_in_leaves_only_the_newest_challenge_of_the_address_active,
        pwl_1_concurrent_replacements_of_one_address_leave_one_active_challenge,
        pwl_1_a_replaced_challenge_cannot_be_claimed_at_an_earlier_time,
        ses_11_deny_sign_ins_marks_each_email_sign_in_of_the_user,
        pwl_1_deny_email_sign_ins_marks_only_the_email_sign_ins_of_the_user,
        pwl_1_ses_11_deny_email_sign_ins_marks_a_claimed_challenge_after_its_expiry,
        ses_11_delete_user_ends_the_email_sign_ins_of_the_user,
        sto_19_find_email_sign_in_gives_none_for_a_deleted_user,
        sto_14_deleting_the_challenge_deletes_the_email_sign_in,
        cry_7_the_kernel_claims_and_counts_an_email_sign_in_challenge,
        pwl_1_find_user_by_email_compares_the_lowercase_form,
        pwl_3_mark_email_verified_keeps_an_earlier_time,
        pwl_1_mark_email_verified_needs_the_address_of_the_challenge,
        pwl_3_find_deleted_user_by_email_gives_only_a_deleted_user,
        sto_19_count_purge_counts_the_email_sign_ins_of_a_deleted_user,
        pwl_7_replace_handoff_then_find_gives_the_source_session,
        pwl_7_a_new_code_replaces_the_earlier_code_of_the_session,
        pwl_7_concurrent_requests_of_one_session_leave_one_open_code,
        pwl_7_a_code_needs_a_valid_source_session,
        pwl_7_find_handoff_gives_only_an_open_code,
        pwl_7_find_handoff_gives_none_without_a_valid_source_session,
        pwl_7_an_exchange_writes_the_session_one_time,
        pwl_7_concurrent_exchanges_give_one_session,
        pwl_7_an_exchange_without_a_valid_source_session_writes_nothing,
        pwl_7_an_exchange_after_the_expiry_of_the_code_writes_nothing,
        sto_3_an_exchange_with_a_duplicate_token_digest_keeps_the_code,
        pwl_7_ses_11_a_deny_closes_the_code_and_keeps_the_session,
        sto_19_count_purge_counts_the_handoffs_of_a_deleted_user,
        ses_5_replace_step_up_then_find_gives_the_challenge_and_the_session,
        ses_5_a_sign_in_link_and_a_handoff_code_are_not_step_up_links,
        ses_5_a_new_step_up_link_ends_the_earlier_link_of_the_session,
        ses_5_concurrent_step_up_requests_of_one_session_leave_one_link,
        ses_5_a_step_up_link_needs_a_valid_session_and_the_verified_address,
        ses_5_a_step_up_completion_rotates_the_token_one_time,
        ses_5_concurrent_step_up_completions_rotate_one_time,
        ses_5_a_step_up_completion_that_does_not_apply_writes_nothing,
        ses_5_a_step_up_completion_after_the_end_of_the_session_writes_nothing,
        ses_5_ses_11_a_deny_ends_the_step_up_link_and_keeps_the_session,
        ses_5_a_change_of_the_address_and_a_deletion_end_the_step_up_link,
        sto_19_count_purge_counts_the_step_up_links_of_a_deleted_user,
        tfa_6_a_new_sign_in_code_replaces_the_earlier_code_of_the_challenge,
        tfa_6_a_sign_in_code_needs_an_open_challenge_and_the_verified_address,
        tfa_6_concurrent_codes_of_one_sign_in_leave_one_code,
        tfa_6_the_cleanup_of_a_challenge_deletes_its_code,
        tfa_6_a_new_step_up_code_ends_the_earlier_code_of_the_session,
        tfa_6_a_step_up_code_and_a_step_up_link_stay_separate,
        tfa_6_concurrent_step_up_codes_of_one_session_leave_one_code,
        tfa_6_a_step_up_code_needs_a_valid_session_and_the_verified_address,
        tfa_6_a_deny_a_new_address_and_a_deletion_end_the_step_up_code,
        sto_19_count_purge_counts_the_second_factor_codes_of_a_deleted_user,
        pwl_1_each_email_sign_in_at_the_same_time_is_written_and_one_stays_open,
        pwl_1_a_new_address_ends_the_verification_of_the_old_address_at_the_same_time,
        pwl_7_one_of_the_handoff_exchanges_at_the_same_time_writes_its_session,
        pwl_7_no_session_stays_when_a_revocation_and_exchanges_occur_at_the_same_time,
        pwl_7_no_handoff_code_stays_when_a_revocation_and_requests_occur_at_the_same_time,
        ses_5_no_step_up_link_stays_when_a_revocation_and_requests_occur_at_the_same_time,
        tfa_6_no_step_up_code_stays_when_a_revocation_and_requests_occur_at_the_same_time,
        ses_5_one_of_the_step_up_completions_at_the_same_time_writes_its_digest,
        ses_5_a_completion_that_loses_to_a_rotation_at_the_same_time_keeps_the_link,
        tfa_6_the_last_wrong_answer_ends_the_sign_in_codes_at_the_same_time,
    }
    admin {
        qa_3_d1_runs_each_case_of_the_admin_suite,
        adm_1_set_global_roles_replaces_the_roles,
        adm_1_a_deleted_user_has_no_global_role,
        adm_1_a_change_with_roles_that_changed_after_the_read_writes_nothing,
        adm_1_a_change_of_a_deleted_user_or_by_a_deleted_administrator_writes_nothing,
        adm_1_a_change_by_a_banned_administrator_writes_nothing,
        adm_1_adm_4_a_change_of_a_user_who_changed_after_the_read_writes_nothing,
        adm_1_two_role_changes_at_the_same_time_write_one_time,
        adm_1_find_any_user_gives_the_roles_the_ban_and_the_time_of_the_deletion,
        adm_1_the_list_gives_the_pages_in_sequence_and_only_the_users_who_are_not_deleted,
        adm_1_the_pages_of_the_list_have_the_filter,
        adm_1_each_filter_of_the_list_is_also_a_filter_of_the_count,
        adm_1_the_filter_for_the_address_has_no_special_character,
        adm_1_update_user_changes_only_the_given_fields,
        adm_1_update_user_with_an_address_has_the_effects_of_set_user_email,
        adm_1_update_user_refuses_the_address_of_a_different_user,
        adm_2_ban_user_deletes_the_sessions_and_ends_the_open_sign_ins,
        adm_2_a_second_ban_replaces_the_first_ban,
        adm_2_a_ban_stops_at_its_end_time,
        adm_2_unban_user_deletes_only_a_ban_in_effect,
        sto_14_the_purge_of_an_administrator_keeps_the_ban,
        sto_14_the_purge_of_a_user_deletes_the_roles_and_the_ban,
        sto_19_count_purge_counts_the_roles_and_the_ban,
        adm_4_find_user_id_by_email_gives_only_an_active_user,
        adm_4_find_deleted_user_id_by_email_gives_only_a_deleted_user,
        adm_4_create_account_writes_the_user_the_roles_and_the_link,
        adm_4_a_create_account_that_fails_writes_nothing,
        adm_4_create_account_by_an_administrator_who_changed_writes_nothing,
        adm_4_two_create_accounts_at_the_same_time_write_one_user,
        adm_1_a_change_with_different_roles_of_the_same_count_or_in_a_different_sequence_is_stale,
        adm_1_a_change_with_the_row_of_a_deleted_or_unknown_user_is_stale,
        adm_1_one_of_the_role_changes_at_the_same_time_writes_its_roles,
        adm_1_one_of_the_changes_of_one_row_at_the_same_time_is_written,
        adm_1_one_of_the_users_gets_an_address_at_the_same_time,
        adm_1_one_of_two_administrators_who_remove_the_roles_of_each_other_stays,
        adm_2_one_of_two_administrators_who_ban_each_other_stays,
        adm_2_one_of_the_bans_at_the_same_time_gives_the_deleted_sessions,
        adm_2_one_of_the_ends_of_a_ban_at_the_same_time_deletes_it,
        adm_4_one_of_the_accounts_with_one_address_at_the_same_time_is_written,
        adm_1_no_account_is_written_after_the_end_of_the_roles_at_the_same_time,
        adm_1_no_account_is_written_after_the_ban_of_its_administrator_at_the_same_time,
        sto_19_no_account_is_written_after_the_deletion_of_its_administrator_at_the_same_time,
    }
    service {
        qa_16_the_worker_refuses_a_request_without_the_secret,
        qa_16_the_worker_removes_each_table_between_two_tests,
        sto_18_the_error_of_a_guard_has_the_name_of_the_guard,
    }
};

/// The binding of the one database of the real service (QA-16).
const SHARED: &str = "DB";

/// Gives the database of the test `index`. In the local runtime, each test has its own database.
pub(crate) fn database(env: &Env, index: impl Display) -> Result<D1Database> {
    env.d1(&format!("DB_{index}")).or_else(|_| env.d1(SHARED))
}

/// Each request without the secret of the run gets the status 404.
///
/// `/tests` gives the names of the tests. `/tests/<name>` runs one test, and it gives
/// `{"error": <text or null>, "notes": [<text>]}`. `/call/<index>/<operation>/<number>` is for
/// `races`. `/clean` removes each table of the shared database. The status 500 is a failure, and the body is its text.
#[event(fetch)]
async fn fetch(request: Request, env: Env, _: worker::Context) -> Result<Response> {
    // The cases of the conformance suite panic. The log of the runtime then has the assertion.
    std::panic::set_hook(Box::new(|panic| worker::console_error!("{panic}")));
    let secret = env.secret(BINDING).ok().map(|secret| secret.to_string());
    let given = request.headers().get(HEADER)?;
    if !permitted(secret.as_deref(), given.as_deref()) {
        return Response::error("not found", 404);
    }
    let path = request.path();
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    let found = match parts.as_slice() {
        ["tests"] => {
            let names: Vec<&str> = TESTS.iter().map(|(name, _)| *name).collect();
            Ok(names.join("\n"))
        }
        ["tests", name] => match TESTS.iter().enumerate().find(|(_, test)| test.0 == *name) {
            Some((index, (_, run))) => {
                let db = database(&env, index)?;
                let notes = Rc::default();
                let context = Context {
                    env,
                    index,
                    db,
                    notes: Rc::clone(&notes),
                };
                let error = run(context).await.err();
                Ok(json!({"error": error, "notes": *notes.borrow()}).to_string())
            }
            None => return Response::error("no such test", 404),
        },
        ["clean"] => clean(&env.d1(SHARED)?).await.map(|()| "ok".to_owned()),
        ["call", index, "use_code", _] => two_factor::use_code(database(&env, index)?).await,
        ["call", index, operation, number] if operation.starts_with(admin::PREFIX) => {
            admin::call(database(&env, index)?, operation, number).await
        }
        ["call", index, operation, number] if operation.starts_with(kernel_races::PREFIX) => {
            kernel_races::call(database(&env, index)?, operation, number).await
        }
        ["call", index, operation, number] if operation.starts_with(tokens::PREFIX) => {
            tokens::call(database(&env, index)?, operation, number).await
        }
        ["call", index, operation, number] if operation.starts_with(api_keys::PREFIX) => {
            api_keys::call(database(&env, index)?, operation, number).await
        }
        ["call", index, operation, number] if operation.starts_with(credential_races::PREFIX) => {
            credential_races::call(database(&env, index)?, operation, number).await
        }
        ["call", index, operation, number] if operation.starts_with(oauth_client::PREFIX) => {
            oauth_client::call(database(&env, index)?, operation, number).await
        }
        ["call", index, operation, number] if operation.starts_with(oauth_provider::PREFIX) => {
            oauth_provider::call(database(&env, index)?, operation, number).await
        }
        ["call", index, operation, number] if operation.starts_with(passwordless::PREFIX) => {
            passwordless::call(database(&env, index)?, operation, number).await
        }
        ["call", index, operation, number] => {
            let db = database(&env, index)?;
            races::call(&db, operation, number.parse().unwrap_or(0)).await
        }
        _ => return Response::error("no such route", 404),
    };
    match found {
        Ok(text) => Response::ok(text),
        Err(text) => Response::error(text, 500),
    }
}
