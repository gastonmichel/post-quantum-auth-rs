//! The conformance suite of the kernel store (QA-3, QA-11 layer 3).
//!
//! Each function of this module is one case of the suite. A case is generic over a
//! [`ConformanceStore`], and it states the contract of the kernel repository traits.
//! Each store crate runs all the cases with the macro
//! [`store_conformance!`](crate::store_conformance), and the cases of
//! [`CREDENTIAL_CASES`] with [`credential_conformance!`](crate::credential_conformance)
//! when it has the credentials feature. Thus each database gives the same
//! results for the same sequence of calls (QA-12).
//!
//! The cases are test code. Thus a failed case panics.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::missing_panics_doc,
    clippy::indexing_slicing
)]

mod admin;
mod api_keys;
mod challenges;
mod counters;
mod credentials;
mod deletion;
mod devices;
mod fixtures;
mod invitations;
mod join;
mod maintenance;
mod oauth_authorization;
mod oauth_client;
mod oauth_logout;
mod oauth_provider;
mod oauth_token;
mod organizations;
mod passkeys;
mod passwordless;
mod principals;
mod sessions;
mod tokens;
mod two_factor;
mod users;

pub use admin::*;
pub use api_keys::*;
pub use challenges::*;
pub use counters::*;
pub use credentials::*;
pub use deletion::*;
pub use devices::*;
pub use invitations::*;
pub use maintenance::*;
pub use oauth_authorization::*;
pub use oauth_client::*;
pub use oauth_logout::*;
pub use oauth_provider::*;
pub use oauth_token::*;
pub use organizations::*;
pub use passkeys::*;
pub use passwordless::*;
pub use principals::*;
pub use sessions::*;
pub use tokens::*;
pub use two_factor::*;
pub use users::*;

use pqauth_core::Store;
use pqauth_core::ports::BoxFuture;
use pqauth_types::{ChallengeId, PrincipalId, PrincipalKind, RecoveryCodeId, Timestamp, UserId};

/// The columns of a recovery code row: the identifier, the key version of the MAC, the MAC,
/// `created_at` and `used_at` (TFA-4).
pub type RecoveryCodeRow = (RecoveryCodeId, u32, [u8; 32], Timestamp, Option<Timestamp>);

/// A store that the conformance suite can examine, and its fixture (QA-3).
///
/// No kernel repository trait deletes a user. The suite must still show that no
/// function gives a deleted user (STO-19). Thus each store gives this fixture.
/// A test crate can implement this trait for its own type, which holds the store.
pub trait ConformanceStore {
    /// The store under test.
    type Store: Store;

    /// Gives the store under test.
    fn store(&self) -> &Self::Store;

    /// Sets the `deleted_at` time of the principal of the user `id` to `at` (STO-19, STO-20).
    /// The other rows of the user stay.
    fn mark_user_deleted(&self, id: UserId, at: Timestamp) -> BoxFuture<'_, ()>;

    /// Writes the column `image_url` of the user `id`, with no repository function (OAP-13).
    fn set_user_image<'a>(&'a self, id: UserId, url: &'a str) -> BoxFuture<'a, ()>;

    /// Gives the kind of the principal `id`, or `None` if the principal does not exist (STO-20).
    fn principal_kind(&self, id: PrincipalId) -> BoxFuture<'_, Option<PrincipalKind>>;

    /// Writes a principal row of the kind `kind`, then a user row with the identifier `id`,
    /// with no repository function. Gives `true` if the store accepts the user row (STO-20).
    fn insert_user_row_of_kind<'a>(
        &'a self,
        id: UserId,
        kind: &'a PrincipalKind,
    ) -> BoxFuture<'a, bool>;

    /// Deletes the principal row `id`, as the purge does (STO-19, STO-20).
    fn delete_principal(&self, id: PrincipalId) -> BoxFuture<'_, ()>;

    /// Reads the attempt count of the challenge `id`, also for a deleted user (STO-19).
    /// Gives `None` if the challenge does not exist.
    fn challenge_attempts(&self, id: ChallengeId) -> BoxFuture<'_, Option<u32>>;

    /// Writes the counter `key` with the count 1 and the end of window `window_end`,
    /// with no repository function (STO-8, STO-9).
    fn insert_counter<'a>(&'a self, key: &'a str, window_end: Timestamp) -> BoxFuture<'a, ()>;

    /// Gives `true` if the counter `key` exists (STO-9).
    fn counter_exists<'a>(&'a self, key: &'a str) -> BoxFuture<'a, bool>;

    /// Reads the recovery code rows of `user`, in the sequence of the identifiers (TFA-4).
    fn recovery_code_rows(&self, user: UserId) -> BoxFuture<'_, Vec<RecoveryCodeRow>>;
}

/// The name of each case of the suite. A store crate must run each one.
pub const CASES: &[&str] = &[
    "arc_13_create_user_then_find_user_gives_the_same_user",
    "arc_13_create_user_refuses_a_second_user_with_the_same_identifier",
    "arc_13_create_user_compares_the_lowercase_form_of_the_address",
    "arc_13_two_users_with_no_address_can_exist",
    "sto_18_a_user_with_null_columns_reads_back_with_none",
    "sto_19_find_user_gives_none_for_a_deleted_user",
    "sto_2_find_user_gives_none_for_an_unknown_user",
    "crd_6_set_user_email_writes_the_address_and_revokes_the_user",
    "crd_6_set_user_email_ends_each_open_reset_link_of_the_user",
    "crd_6_set_user_email_marks_each_sign_in_challenge_of_the_user",
    "crd_6_set_user_email_ends_each_open_verification_link_of_the_user",
    "pwl_1_set_user_email_ends_each_email_sign_in_of_the_user",
    "crd_6_set_user_email_gives_the_address_that_it_replaced",
    "api_9_find_user_profile_gives_the_user_and_its_image",
    "api_9_update_user_profile_changes_only_the_given_fields",
    "sto_19_update_user_profile_writes_nothing_for_a_deleted_user",
    "plt_2_change_user_profile_tells_the_fields_that_changed",
    "sto_15_find_session_gives_the_session_and_its_user",
    "sto_18_a_session_with_null_columns_reads_back_with_none",
    "ses_2_find_session_gives_none_at_the_idle_limit",
    "ses_2_find_session_gives_none_at_the_absolute_limit",
    "sto_19_find_session_gives_none_for_a_deleted_user",
    "ses_1_find_session_gives_none_for_an_unknown_digest",
    "sto_14_create_session_refuses_an_unknown_user",
    "sto_3_a_session_with_a_duplicate_digest_or_identifier_writes_nothing",
    "ses_2_touch_session_writes_only_when_last_seen_at_is_before_the_limit",
    "ses_3_rotate_session_replaces_the_digest_and_applies_the_rotation",
    "ses_3_rotate_session_with_a_wrong_digest_writes_nothing",
    "ses_3_rotate_session_without_a_method_keeps_the_methods",
    "ses_5_find_session_by_id_gives_the_live_session_and_its_digest",
    "ses_5_find_session_by_id_gives_none_for_a_session_that_ended",
    "sto_3_rotate_session_to_a_digest_that_exists_is_refused",
    "arc_6_rotate_session_with_a_wrong_digest_to_a_digest_that_exists_gives_false",
    "sto_11_a_repeated_method_updates_its_row_and_adds_no_row",
    "sto_15_list_sessions_gives_the_live_sessions_of_the_user_with_their_methods",
    "sto_19_list_sessions_gives_nothing_for_a_deleted_user",
    "sto_2_delete_session_deletes_only_a_session_of_the_user",
    "sto_2_delete_sessions_deletes_each_session_of_the_user_but_not_the_exception",
    "sto_14_deleting_a_session_deletes_its_methods",
    "sto_12_create_pending_sign_in_then_find_gives_both_rows",
    "sto_18_a_challenge_with_null_columns_reads_back_with_none",
    "sto_12_find_pending_sign_in_gives_none_for_a_challenge_with_no_flow_row",
    "sto_3_a_duplicate_challenge_writes_nothing",
    "sto_3_a_challenge_with_a_secret_digest_that_exists_writes_nothing",
    "sto_14_a_challenge_for_an_unknown_user_is_refused",
    "sto_14_a_pending_sign_in_with_an_unknown_device_is_refused",
    "sto_19_a_challenge_of_a_deleted_user_is_not_found_and_cannot_be_claimed",
    "sto_19_count_failure_counts_nothing_for_a_challenge_of_a_deleted_user",
    "arc_6_exactly_one_of_n_concurrent_claims_wins",
    "arc_6_a_claim_fails_at_the_expiry_and_after_a_claim",
    "tfa_1_the_factor_kinds_of_a_pending_sign_in_come_back_as_stored",
    "ses_11_expire_challenge_ends_the_challenge_one_time",
    "ses_11_deny_challenge_keeps_the_first_mark_and_consumes_the_challenge",
    "ses_11_deny_sign_ins_marks_each_sign_in_challenge_of_the_user",
    "ses_11_deny_sign_ins_marks_a_claimed_challenge_after_its_expiry",
    "pky_9_deny_sign_ins_ends_an_open_passkey_registration",
    "pky_10_the_purpose_and_the_method_of_a_passkey_sign_in_come_back_as_stored",
    "pky_12_deny_sign_ins_ends_an_open_passkey_factor_challenge",
    "ses_12_a_provider_sign_in_challenge_comes_back_as_stored",
    "ses_12_the_identity_of_a_pending_sign_in_comes_back_as_stored",
    "ses_12_deny_email_sign_ins_also_marks_the_provider_sign_ins_of_the_user",
    "tfa_8_an_enrollment_challenge_comes_back_as_stored",
    "tfa_8_ses_11_deny_email_sign_ins_also_marks_the_enrollments_of_the_user",
    "ses_11_replace_challenge_leaves_one_open_challenge_of_the_user_and_purpose",
    "cry_7_concurrent_failures_never_count_too_low_and_stop_at_the_limit",
    "cry_7_count_failure_stops_after_a_claim_and_at_the_expiry",
    "ses_10_create_device_then_find_device_gives_the_same_device",
    "sto_18_a_device_with_null_columns_reads_back_with_none",
    "ses_11_find_device_gives_none_at_the_expiry_and_for_a_different_user",
    "sto_14_create_device_refuses_an_unknown_user_and_a_duplicate_digest",
    "ses_11_touch_device_writes_the_time_the_expiry_and_the_address",
    "ses_11_list_devices_gives_the_devices_of_the_user_that_do_not_expire",
    "ses_10_delete_device_deletes_only_a_device_of_the_user",
    "ses_11_delete_devices_deletes_each_device_of_the_user_only",
    "ses_10_deleting_a_device_deletes_its_pending_sign_ins",
    "tfa_5_set_device_skip_needs_the_completed_sign_in_of_the_user",
    "tfa_5_set_device_skip_refuses_a_denied_sign_in",
    "tfa_5_set_device_skip_refuses_a_sign_in_whose_pending_row_is_gone",
    "tfa_5_set_device_skip_refuses_a_device_that_is_not_the_device_of_the_sign_in",
    "tfa_5_clear_device_skip_clears_only_the_skip_of_a_device_of_the_user",
    "sto_20_create_user_writes_a_principal_of_the_kind_user_with_the_same_identifier",
    "sto_3_a_user_with_a_duplicate_address_writes_no_principal",
    "sto_20_the_store_refuses_a_user_row_whose_principal_has_a_different_kind",
    "sto_20_deleting_the_principal_deletes_the_user_and_each_row_that_it_owns",
    "sto_19_delete_user_marks_the_user_deleted_and_deletes_its_sessions_and_devices",
    "sto_19_restore_user_brings_back_a_deleted_user_and_its_owned_rows",
    "sto_19_purge_user_deletes_only_a_deleted_user_and_each_row_that_it_owns",
    "sto_19_a_session_for_a_deleted_user_is_not_written",
    "sto_19_a_known_device_for_a_deleted_user_is_not_written",
    "sto_9_delete_expired_sessions_deletes_at_most_the_limit_and_no_live_session",
    "sto_9_delete_expired_challenges_deletes_at_most_the_limit_and_no_open_challenge",
    "sto_9_delete_expired_counters_deletes_at_most_the_limit_and_no_counter_in_its_window",
    "sto_9_list_deleted_users_gives_at_most_the_limit_after_the_cursor",
    "sto_9_purge_deleted_user_deletes_only_a_user_deleted_before_the_time",
];

/// The name of each case that uses the credentials feature (STO-2): the cases of
/// `CredentialStore` and the purge plan with its password count. A store crate with the
/// credentials feature must run each one, with the macro
/// [`credential_conformance!`](crate::credential_conformance).
pub const CREDENTIAL_CASES: &[&str] = &[
    "crd_1_create_pending_sign_up_then_find_gives_both_rows",
    "sto_18_a_pending_sign_up_with_null_columns_reads_back_with_none",
    "sto_3_a_pending_sign_up_with_a_duplicate_secret_digest_writes_nothing",
    "crd_4_expire_pending_sign_ups_ends_the_challenges_of_the_address_only",
    "crd_4_replace_pending_sign_up_leaves_only_the_newest_token_of_the_address_active",
    "crd_4_concurrent_replacements_of_one_address_leave_one_active_token",
    "crd_4_find_newest_pending_sign_up_gives_the_row_of_the_last_replacement",
    "crd_4_renew_pending_sign_up_replaces_only_the_newest_open_sign_up",
    "crd_4_renew_pending_sign_up_writes_nothing_when_an_account_has_the_address",
    "crd_4_renew_verification_link_needs_the_same_address_that_is_not_verified",
    "crd_1_find_user_by_email_compares_the_lowercase_form",
    "sto_19_find_user_by_email_gives_none_for_a_deleted_user",
    "sto_3_create_user_with_password_writes_the_user_and_its_password",
    "sto_18_a_password_with_null_columns_reads_back_with_none",
    "sto_3_a_user_with_password_and_a_duplicate_address_writes_nothing",
    "sto_19_find_password_gives_none_for_a_deleted_user",
    "cry_3_count_passwords_with_pepper_version_counts_the_rows_of_the_version",
    "sto_14_deleting_the_principal_deletes_the_password",
    "crd_6_create_password_writes_only_a_first_password",
    "ses_11_require_password_reset_keeps_the_first_mark",
    "cry_9_rehash_password_replaces_only_the_expected_hash",
    "crd_5_find_user_challenge_gives_the_challenge_of_a_live_user",
    "crd_4_mark_email_verified_keeps_an_earlier_time",
    "ses_11_mark_email_verified_gives_false_when_it_changes_no_row",
    "crd_5_replace_password_replaces_the_row_of_the_user",
    "crd_6_replace_unchanged_password_needs_the_hash_that_the_flow_read",
    "crd_5_complete_password_reset_claims_the_link_and_revokes_the_user",
    "crd_5_complete_password_reset_writes_a_first_password",
    "ses_11_each_batch_with_a_deny_marks_a_claimed_challenge_after_its_expiry",
    "crd_5_a_complete_password_reset_that_fails_writes_no_row",
    "crd_6_complete_password_change_writes_the_password_and_revokes_the_other_sessions",
    "crd_6_complete_first_password_writes_the_password_and_revokes_the_other_sessions",
    "crd_5_replace_user_challenge_leaves_one_open_challenge_of_the_user_and_purpose",
    "crd_5_end_reset_links_ends_the_reset_links_of_the_user_only",
    "crd_5_complete_password_reset_ends_each_other_reset_link_of_the_user",
    "adm_4_complete_password_reset_verifies_the_address",
    "adm_4_complete_first_password_ends_each_open_reset_link_of_the_user",
    "crd_1_find_deleted_user_by_email_gives_only_a_deleted_user",
    "crd_6_create_email_change_then_find_gives_the_change_from_each_link",
    "crd_6_answer_email_change_applies_the_change_after_both_links",
    "crd_6_answer_email_change_with_a_taken_address_writes_no_row",
    "crd_6_cancel_email_change_ends_the_two_links_of_the_user_only",
    "crd_6_answer_email_change_ends_each_open_reset_link_of_the_user",
    "crd_6_answer_email_change_marks_each_sign_in_challenge_of_the_user",
    "crd_6_answer_email_change_ends_each_open_verification_link_of_the_user",
    "pwl_1_answer_email_change_ends_each_email_sign_in_of_the_user",
    "pwl_1_a_password_change_ends_each_email_sign_in_of_the_user",
    // The plan counts the password rows (STO-19).
    "sto_19_count_purge_counts_the_rows_of_each_table_for_a_deleted_user_only",
];

/// The name of each case that uses the passwordless feature (STO-2): the cases of
/// `PasswordlessStore`. A store crate with the passwordless feature must run each one, with
/// the macro [`passwordless_conformance!`](crate::passwordless_conformance).
pub const PASSWORDLESS_CASES: &[&str] = &[
    "pwl_1_replace_email_sign_in_then_find_gives_both_rows",
    "sto_18_an_email_sign_in_with_null_columns_reads_back_with_none",
    "pwl_1_find_email_sign_in_gives_none_for_a_challenge_with_no_flow_row",
    "sto_3_an_email_sign_in_with_a_duplicate_secret_digest_writes_nothing",
    "pwl_1_replace_email_sign_in_leaves_only_the_newest_challenge_of_the_address_active",
    "pwl_1_concurrent_replacements_of_one_address_leave_one_active_challenge",
    "pwl_1_a_replaced_challenge_cannot_be_claimed_at_an_earlier_time",
    "ses_11_deny_sign_ins_marks_each_email_sign_in_of_the_user",
    "pwl_1_deny_email_sign_ins_marks_only_the_email_sign_ins_of_the_user",
    "pwl_1_ses_11_deny_email_sign_ins_marks_a_claimed_challenge_after_its_expiry",
    "ses_11_delete_user_ends_the_email_sign_ins_of_the_user",
    "sto_19_find_email_sign_in_gives_none_for_a_deleted_user",
    "sto_14_deleting_the_challenge_deletes_the_email_sign_in",
    "cry_7_the_kernel_claims_and_counts_an_email_sign_in_challenge",
    "pwl_1_find_user_by_email_compares_the_lowercase_form",
    "pwl_3_mark_email_verified_keeps_an_earlier_time",
    "pwl_1_mark_email_verified_needs_the_address_of_the_challenge",
    "pwl_3_find_deleted_user_by_email_gives_only_a_deleted_user",
    "sto_19_count_purge_counts_the_email_sign_ins_of_a_deleted_user",
    "pwl_7_replace_handoff_then_find_gives_the_source_session",
    "pwl_7_a_new_code_replaces_the_earlier_code_of_the_session",
    "pwl_7_concurrent_requests_of_one_session_leave_one_open_code",
    "pwl_7_a_code_needs_a_valid_source_session",
    "pwl_7_find_handoff_gives_only_an_open_code",
    "pwl_7_find_handoff_gives_none_without_a_valid_source_session",
    "pwl_7_an_exchange_writes_the_session_one_time",
    "pwl_7_concurrent_exchanges_give_one_session",
    "pwl_7_an_exchange_without_a_valid_source_session_writes_nothing",
    "pwl_7_an_exchange_after_the_expiry_of_the_code_writes_nothing",
    "sto_3_an_exchange_with_a_duplicate_token_digest_keeps_the_code",
    "pwl_7_ses_11_a_deny_closes_the_code_and_keeps_the_session",
    "sto_19_count_purge_counts_the_handoffs_of_a_deleted_user",
    "ses_5_replace_step_up_then_find_gives_the_challenge_and_the_session",
    "ses_5_a_sign_in_link_and_a_handoff_code_are_not_step_up_links",
    "ses_5_a_new_step_up_link_ends_the_earlier_link_of_the_session",
    "ses_5_concurrent_step_up_requests_of_one_session_leave_one_link",
    "ses_5_a_step_up_link_needs_a_valid_session_and_the_verified_address",
    "ses_5_a_step_up_completion_rotates_the_token_one_time",
    "ses_5_concurrent_step_up_completions_rotate_one_time",
    "ses_5_a_step_up_completion_that_does_not_apply_writes_nothing",
    "ses_5_a_step_up_completion_after_the_end_of_the_session_writes_nothing",
    "ses_5_ses_11_a_deny_ends_the_step_up_link_and_keeps_the_session",
    "ses_5_a_change_of_the_address_and_a_deletion_end_the_step_up_link",
    "sto_19_count_purge_counts_the_step_up_links_of_a_deleted_user",
    "tfa_6_a_new_sign_in_code_replaces_the_earlier_code_of_the_challenge",
    "tfa_6_a_sign_in_code_needs_an_open_challenge_and_the_verified_address",
    "tfa_6_concurrent_codes_of_one_sign_in_leave_one_code",
    "tfa_6_the_cleanup_of_a_challenge_deletes_its_code",
    "tfa_6_a_new_step_up_code_ends_the_earlier_code_of_the_session",
    "tfa_6_a_step_up_code_and_a_step_up_link_stay_separate",
    "tfa_6_concurrent_step_up_codes_of_one_session_leave_one_code",
    "tfa_6_a_step_up_code_needs_a_valid_session_and_the_verified_address",
    "tfa_6_a_deny_a_new_address_and_a_deletion_end_the_step_up_code",
    "sto_19_count_purge_counts_the_second_factor_codes_of_a_deleted_user",
];

/// The name of each case that uses `PasswordlessStore` and `CredentialStore` together
/// (STO-2). A store crate with the two features must run each one, with the macro
/// [`handoff_password_conformance!`](crate::handoff_password_conformance).
pub const HANDOFF_PASSWORD_CASES: &[&str] = &[
    "pwl_7_a_password_change_closes_the_code_of_the_kept_session",
    "pwl_7_a_first_password_closes_the_code_of_the_kept_session",
    "pwl_7_a_password_reset_closes_the_code_of_the_user",
    "ses_5_each_password_batch_ends_the_step_up_link",
    "tfa_6_each_password_batch_ends_the_step_up_code",
];

/// The name of each case of `TwoFactorStore` (TFA-3, TFA-4, TFA-8). A store crate with the
/// two-factor feature must run each one.
pub const TWO_FACTOR_CASES: &[&str] = &[
    "tfa_3_write_pending_totp_then_find_gives_the_same_row",
    "tfa_3_write_pending_totp_replaces_only_a_pending_factor",
    "tfa_3_activate_totp_needs_a_pending_factor_that_did_not_expire",
    "tfa_3_accept_totp_step_refuses_a_used_or_earlier_step",
    "tfa_3_activate_and_accept_need_the_examined_enrollment",
    "cry_3_activate_and_accept_write_the_sealed_secret_of_the_row",
    "cry_3_accept_totp_step_keeps_a_secret_under_a_newer_key_version",
    "cry_3_count_totp_with_key_version_counts_the_rows_of_the_version",
    "cry_3_count_recovery_codes_with_key_version_counts_the_unused_codes_of_the_version",
    "tfa_3_concurrent_accepts_of_one_step_give_one_success",
    "tfa_4_use_recovery_code_uses_a_code_one_time",
    "tfa_4_concurrent_uses_of_one_code_give_one_success",
    "tfa_4_replace_recovery_codes_replaces_the_set_of_an_active_factor",
    "tfa_4_each_write_of_the_codes_stores_each_column_of_each_code",
    "tfa_4_an_empty_set_of_codes_writes_no_row",
    "sto_3_a_set_with_a_duplicate_code_writes_nothing",
    "tfa_4_concurrent_replacements_leave_one_set",
    "tfa_8_delete_totp_deletes_the_factor_and_the_codes_of_the_user",
    "tfa_8_delete_enrollment_deletes_only_the_active_factor_of_the_enrollment",
    "sto_19_the_two_factor_rows_of_a_deleted_user_do_not_operate",
    "sto_14_deleting_the_principal_deletes_the_two_factor_rows",
    "sto_19_count_purge_counts_the_two_factor_rows",
    "tfa_5_each_change_of_a_factor_ends_the_skips_of_the_user",
    "tfa_5_a_call_that_changes_no_factor_keeps_the_skips",
    "tfa_4_remove_factors_deletes_the_factors_and_ends_the_sign_ins_and_the_skips",
    "tfa_4_remove_factors_with_no_active_factor_ends_no_sign_in",
    "sto_19_remove_factors_refuses_a_deleted_and_an_unknown_user",
    "tfa_3_import_totp_writes_an_active_factor_one_time",
    "tfa_3_import_totp_that_fails_writes_nothing",
    "tfa_3_concurrent_imports_give_one_success",
    "pky_12_enable_passkey_factor_writes_the_choice_and_the_codes",
    "pky_12_enable_passkey_factor_keeps_the_codes_of_an_active_totp_factor",
    "pky_12_concurrent_enables_give_one_choice_and_one_set",
    "pky_12_disable_passkey_factor_deletes_the_choice_and_the_last_codes",
    "pky_12_the_codes_stay_while_the_user_has_one_of_the_two_factors",
    "pky_12_replace_recovery_codes_accepts_the_choice",
    "pky_12_remove_factors_removes_the_choice_and_the_totp_factor",
    "pky_12_sto_19_the_choice_of_a_deleted_user_does_not_operate",
    "pky_12_sto_19_count_purge_counts_the_choice_and_the_purge_deletes_it",
    "pky_12_tfa_8_delete_totp_if_passkey_factor_needs_the_choice",
    "pky_12_tfa_8_disable_passkey_factor_if_totp_needs_an_active_totp_factor",
    "pky_12_tfa_8_concurrent_removals_of_the_two_factors_leave_one",
];

/// The name of each case of the OAuth client feature (STO-2): the cases of
/// `OAuthClientStore`. A store crate with that feature must run each one, with the macro
/// [`oauth_client_conformance!`](crate::oauth_client_conformance).
pub const OAUTH_CLIENT_CASES: &[&str] = &[
    "oac_1_create_flow_then_find_flow_gives_both_rows",
    "sto_3_a_flow_that_breaks_a_constraint_writes_nothing",
    "oac_5_a_link_flow_goes_away_with_its_session",
    "ses_5_a_step_up_flow_has_its_session_and_goes_away_with_it",
    "oac_1_exactly_one_of_n_concurrent_callbacks_claims_a_flow",
    "oac_5_create_user_with_identity_then_find_gives_the_same_rows",
    "oac_5_an_identity_is_unique_on_provider_and_subject",
    "oac_5_concurrent_sign_ups_of_one_subject_write_one_identity",
    "oac_5_link_identity_needs_the_session_of_the_user",
    "oac_5_link_identity_needs_the_verified_address_of_the_user",
    "oac_5_link_identity_refuses_the_verified_address_of_a_different_user",
    "oac_5_a_link_of_an_identity_that_exists_is_a_constraint_error",
    "oac_6_update_identity_replaces_the_address_the_tokens_and_the_scopes",
    "oac_5_list_identities_gives_the_first_linked_identity_first",
    "oac_5_delete_identity_deletes_one_identity_of_the_user",
    "oac_5_delete_identity_needs_the_other_identity",
    "oac_5_two_concurrent_deletes_leave_one_identity",
    "oac_6_claim_refresh_gives_one_claim_until_its_end",
    "oac_6_release_refresh_ends_only_the_claim_of_its_caller",
    "oac_6_finish_refresh_never_replaces_newer_tokens",
    "oac_6_a_sign_in_during_a_refresh_keeps_its_tokens",
    "cry_3_count_sealed_with_key_version_counts_the_identities_and_the_flows",
    "oac_6_delete_user_erases_the_tokens_and_hides_the_identities",
    "oac_5_the_finds_by_address_tell_a_live_user_from_a_deleted_user",
    "sto_14_deleting_the_principal_deletes_the_identities",
    "sto_19_count_purge_counts_the_rows_of_the_provider_sign_in",
    "sto_9_the_cleanup_deletes_the_flow_of_an_expired_challenge",
    "oac_14_find_id_token_challenge_gives_the_challenge_of_its_digest",
];
