//! The store conformance suite on Postgres (QA-3, QA-12).

use core::future::Future;

use pqauth_core::ports::BoxFuture;
use pqauth_store_postgres::PgStore;
use pqauth_testkit::conformance::{ConformanceStore, RecoveryCodeRow};
use pqauth_types::{ChallengeId, PrincipalId, PrincipalKind, Timestamp, UserId};
use sqlx::PgPool;

use crate::support::{TestDatabase, run};

/// The store under test and a pool for the fixture.
pub struct Case {
    store: PgStore,
    pub pool: PgPool,
}

impl ConformanceStore for Case {
    type Store = PgStore;

    fn store(&self) -> &PgStore {
        &self.store
    }

    fn mark_user_deleted(&self, id: UserId, at: Timestamp) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let micros = at.unix_micros();
            let at = time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(micros) * 1_000)
                .unwrap();
            let id = sqlx::types::Uuid::parse_str(&id.to_string()).unwrap();
            let result = sqlx::query(include_str!("../sql/user_mark_deleted.sql"))
                .bind(id)
                .bind(at)
                .execute(&self.pool)
                .await
                .unwrap();
            assert_eq!(result.rows_affected(), 1);
        })
    }

    fn set_user_image<'a>(&'a self, id: UserId, url: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let id = sqlx::types::Uuid::parse_str(&id.to_string()).unwrap();
            let result = sqlx::query(include_str!("../sql/user_set_image.sql"))
                .bind(url)
                .bind(id)
                .execute(&self.pool)
                .await
                .unwrap();
            assert_eq!(result.rows_affected(), 1);
        })
    }

    fn challenge_attempts(&self, id: ChallengeId) -> BoxFuture<'_, Option<u32>> {
        Box::pin(async move {
            let id = sqlx::types::Uuid::parse_str(&id.to_string()).unwrap();
            let attempts: Option<i64> =
                sqlx::query_scalar(include_str!("../sql/challenge_attempts.sql"))
                    .bind(id)
                    .fetch_optional(&self.pool)
                    .await
                    .unwrap();
            attempts.map(|count| u32::try_from(count).unwrap())
        })
    }

    fn principal_kind(&self, id: PrincipalId) -> BoxFuture<'_, Option<PrincipalKind>> {
        Box::pin(async move {
            let id = sqlx::types::Uuid::parse_str(&id.to_string()).unwrap();
            let kind: Option<String> =
                sqlx::query_scalar(include_str!("../sql/principal_kind.sql"))
                    .bind(id)
                    .fetch_optional(&self.pool)
                    .await
                    .unwrap();
            kind.map(|kind| kind.parse().unwrap())
        })
    }

    fn insert_user_row_of_kind<'a>(
        &'a self,
        id: UserId,
        kind: &'a PrincipalKind,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let id = sqlx::types::Uuid::parse_str(&id.to_string()).unwrap();
            let at = time::OffsetDateTime::UNIX_EPOCH;
            sqlx::query(include_str!("../sql/principal_insert.sql"))
                .bind(id)
                .bind(kind.as_str())
                .bind(at)
                .execute(&self.pool)
                .await
                .unwrap();
            let result = sqlx::query(include_str!("../sql/user_row_insert.sql"))
                .bind(id)
                .bind(at)
                .execute(&self.pool)
                .await;
            accepted(result)
        })
    }

    fn insert_counter<'a>(&'a self, key: &'a str, window_end: Timestamp) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let micros = window_end.unix_micros();
            let window_end =
                time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(micros) * 1_000)
                    .unwrap();
            sqlx::query(include_str!("../sql/counter_insert.sql"))
                .bind(key)
                .bind(window_end)
                .execute(&self.pool)
                .await
                .unwrap();
        })
    }

    fn counter_exists<'a>(&'a self, key: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let found: Option<String> = sqlx::query_scalar(include_str!("../sql/counter_find.sql"))
                .bind(key)
                .fetch_optional(&self.pool)
                .await
                .unwrap();
            found.is_some()
        })
    }

    fn recovery_code_rows(&self, user: UserId) -> BoxFuture<'_, Vec<RecoveryCodeRow>> {
        type Columns = (
            sqlx::types::Uuid,
            i64,
            [u8; 32],
            time::OffsetDateTime,
            Option<time::OffsetDateTime>,
        );
        let timestamp = |at: time::OffsetDateTime| {
            let micros = i64::try_from(at.unix_timestamp_nanos() / 1_000).unwrap();
            Timestamp::from_unix_micros(micros).unwrap()
        };
        Box::pin(async move {
            let user = sqlx::types::Uuid::parse_str(&user.to_string()).unwrap();
            let rows: Vec<Columns> = sqlx::query_as(include_str!("../sql/recovery_codes_find.sql"))
                .bind(user)
                .fetch_all(&self.pool)
                .await
                .unwrap();
            rows.into_iter()
                .map(|(id, version, mac, created_at, used_at)| {
                    (
                        id.to_string().parse().unwrap(),
                        u32::try_from(version).unwrap(),
                        mac,
                        timestamp(created_at),
                        used_at.map(timestamp),
                    )
                })
                .collect()
        })
    }

    fn delete_principal(&self, id: PrincipalId) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let id = sqlx::types::Uuid::parse_str(&id.to_string()).unwrap();
            let result = sqlx::query(include_str!("../sql/principal_delete.sql"))
                .bind(id)
                .execute(&self.pool)
                .await
                .unwrap();
            assert_eq!(result.rows_affected(), 1);
        })
    }
}

/// Gives `true` for a write that the database accepted, and `false` for a write that a
/// foreign key refused. Any other error is a failure of the test.
fn accepted<T>(result: Result<T, sqlx::Error>) -> bool {
    match result {
        Ok(_) => true,
        Err(error) => {
            let kind = error
                .as_database_error()
                .map(sqlx::error::DatabaseError::kind);
            assert_eq!(
                kind,
                Some(sqlx::error::ErrorKind::ForeignKeyViolation),
                "{error}"
            );
            false
        }
    }
}

/// Runs a case on a new copy of the migrated template (QA-16).
pub fn harness<F: Future<Output = ()>>(case: impl FnOnce(Case) -> F) {
    let database = TestDatabase::migrated("qa_3");
    run(async {
        let pool = database.pool().await;
        case(Case {
            store: PgStore::new(pool.clone()),
            pool,
        })
        .await;
    });
}

pqauth_testkit::store_conformance! { harness;
    #[test] fn arc_13_create_user_then_find_user_gives_the_same_user;
    #[test] fn arc_13_create_user_refuses_a_second_user_with_the_same_identifier;
    #[test] fn arc_13_create_user_compares_the_lowercase_form_of_the_address;
    #[test] fn arc_13_two_users_with_no_address_can_exist;
    #[test] fn sto_18_a_user_with_null_columns_reads_back_with_none;
    #[test] fn sto_19_find_user_gives_none_for_a_deleted_user;
    #[test] fn sto_2_find_user_gives_none_for_an_unknown_user;
    #[test] fn crd_6_set_user_email_writes_the_address_and_revokes_the_user;
    #[test] fn crd_6_set_user_email_ends_each_open_reset_link_of_the_user;
    #[test] fn crd_6_set_user_email_marks_each_sign_in_challenge_of_the_user;
    #[test] fn crd_6_set_user_email_ends_each_open_verification_link_of_the_user;
    #[test] fn pwl_1_set_user_email_ends_each_email_sign_in_of_the_user;
    #[test] fn crd_6_set_user_email_gives_the_address_that_it_replaced;
    #[test] fn api_9_find_user_profile_gives_the_user_and_its_image;
    #[test] fn api_9_update_user_profile_changes_only_the_given_fields;
    #[test] fn sto_19_update_user_profile_writes_nothing_for_a_deleted_user;
    #[test] fn plt_2_change_user_profile_tells_the_fields_that_changed;
    #[test] fn sto_15_find_session_gives_the_session_and_its_user;
    #[test] fn sto_18_a_session_with_null_columns_reads_back_with_none;
    #[test] fn ses_2_find_session_gives_none_at_the_idle_limit;
    #[test] fn ses_2_find_session_gives_none_at_the_absolute_limit;
    #[test] fn sto_19_find_session_gives_none_for_a_deleted_user;
    #[test] fn ses_1_find_session_gives_none_for_an_unknown_digest;
    #[test] fn sto_14_create_session_refuses_an_unknown_user;
    #[test] fn sto_3_a_session_with_a_duplicate_digest_or_identifier_writes_nothing;
    #[test] fn ses_2_touch_session_writes_only_when_last_seen_at_is_before_the_limit;
    #[test] fn ses_3_rotate_session_replaces_the_digest_and_applies_the_rotation;
    #[test] fn ses_3_rotate_session_with_a_wrong_digest_writes_nothing;
    #[test] fn ses_3_rotate_session_without_a_method_keeps_the_methods;
    #[test] fn ses_5_find_session_by_id_gives_the_live_session_and_its_digest;
    #[test] fn ses_5_find_session_by_id_gives_none_for_a_session_that_ended;
    #[test] fn sto_3_rotate_session_to_a_digest_that_exists_is_refused;
    #[test] fn arc_6_rotate_session_with_a_wrong_digest_to_a_digest_that_exists_gives_false;
    #[test] fn sto_11_a_repeated_method_updates_its_row_and_adds_no_row;
    #[test] fn sto_15_list_sessions_gives_the_live_sessions_of_the_user_with_their_methods;
    #[test] fn sto_19_list_sessions_gives_nothing_for_a_deleted_user;
    #[test] fn sto_2_delete_session_deletes_only_a_session_of_the_user;
    #[test] fn sto_2_delete_sessions_deletes_each_session_of_the_user_but_not_the_exception;
    #[test] fn sto_14_deleting_a_session_deletes_its_methods;
    #[test] fn sto_12_create_pending_sign_in_then_find_gives_both_rows;
    #[test] fn sto_18_a_challenge_with_null_columns_reads_back_with_none;
    #[test] fn sto_12_find_pending_sign_in_gives_none_for_a_challenge_with_no_flow_row;
    #[test] fn sto_3_a_duplicate_challenge_writes_nothing;
    #[test] fn sto_3_a_challenge_with_a_secret_digest_that_exists_writes_nothing;
    #[test] fn sto_14_a_challenge_for_an_unknown_user_is_refused;
    #[test] fn sto_14_a_pending_sign_in_with_an_unknown_device_is_refused;
    #[test] fn sto_19_a_challenge_of_a_deleted_user_is_not_found_and_cannot_be_claimed;
    #[test] fn sto_19_count_failure_counts_nothing_for_a_challenge_of_a_deleted_user;
    #[test] fn arc_6_exactly_one_of_n_concurrent_claims_wins;
    #[test] fn arc_6_a_claim_fails_at_the_expiry_and_after_a_claim;
    #[test] fn tfa_1_the_factor_kinds_of_a_pending_sign_in_come_back_as_stored;
    #[test] fn ses_11_expire_challenge_ends_the_challenge_one_time;
    #[test] fn ses_11_deny_challenge_keeps_the_first_mark_and_consumes_the_challenge;
    #[test] fn ses_11_deny_sign_ins_marks_each_sign_in_challenge_of_the_user;
    #[test] fn ses_11_deny_sign_ins_marks_a_claimed_challenge_after_its_expiry;
    #[test] fn pky_9_deny_sign_ins_ends_an_open_passkey_registration;
    #[test] fn pky_10_the_purpose_and_the_method_of_a_passkey_sign_in_come_back_as_stored;
    #[test] fn pky_12_deny_sign_ins_ends_an_open_passkey_factor_challenge;
    #[test] fn ses_12_a_provider_sign_in_challenge_comes_back_as_stored;
    #[test] fn ses_12_the_identity_of_a_pending_sign_in_comes_back_as_stored;
    #[test] fn ses_12_deny_email_sign_ins_also_marks_the_provider_sign_ins_of_the_user;
    #[test] fn tfa_8_an_enrollment_challenge_comes_back_as_stored;
    #[test] fn tfa_8_ses_11_deny_email_sign_ins_also_marks_the_enrollments_of_the_user;
    #[test] fn ses_11_replace_challenge_leaves_one_open_challenge_of_the_user_and_purpose;
    #[test] fn cry_7_concurrent_failures_never_count_too_low_and_stop_at_the_limit;
    #[test] fn cry_7_count_failure_stops_after_a_claim_and_at_the_expiry;
    #[test] fn ses_10_create_device_then_find_device_gives_the_same_device;
    #[test] fn sto_18_a_device_with_null_columns_reads_back_with_none;
    #[test] fn ses_11_find_device_gives_none_at_the_expiry_and_for_a_different_user;
    #[test] fn sto_14_create_device_refuses_an_unknown_user_and_a_duplicate_digest;
    #[test] fn ses_11_touch_device_writes_the_time_the_expiry_and_the_address;
    #[test] fn ses_11_list_devices_gives_the_devices_of_the_user_that_do_not_expire;
    #[test] fn ses_10_delete_device_deletes_only_a_device_of_the_user;
    #[test] fn ses_11_delete_devices_deletes_each_device_of_the_user_only;
    #[test] fn ses_10_deleting_a_device_deletes_its_pending_sign_ins;
    #[test] fn tfa_5_set_device_skip_needs_the_completed_sign_in_of_the_user;
    #[test] fn tfa_5_set_device_skip_refuses_a_denied_sign_in;
    #[test] fn tfa_5_set_device_skip_refuses_a_sign_in_whose_pending_row_is_gone;
    #[test] fn tfa_5_set_device_skip_refuses_a_device_that_is_not_the_device_of_the_sign_in;
    #[test] fn tfa_5_clear_device_skip_clears_only_the_skip_of_a_device_of_the_user;
    #[test] fn sto_20_create_user_writes_a_principal_of_the_kind_user_with_the_same_identifier;
    #[test] fn sto_3_a_user_with_a_duplicate_address_writes_no_principal;
    #[test] fn sto_20_the_store_refuses_a_user_row_whose_principal_has_a_different_kind;
    #[test] fn sto_20_deleting_the_principal_deletes_the_user_and_each_row_that_it_owns;
    #[test] fn sto_19_delete_user_marks_the_user_deleted_and_deletes_its_sessions_and_devices;
    #[test] fn sto_19_restore_user_brings_back_a_deleted_user_and_its_owned_rows;
    #[test] fn sto_19_purge_user_deletes_only_a_deleted_user_and_each_row_that_it_owns;
    #[test] fn sto_19_a_session_for_a_deleted_user_is_not_written;
    #[test] fn sto_19_a_known_device_for_a_deleted_user_is_not_written;
    #[test] fn sto_9_delete_expired_sessions_deletes_at_most_the_limit_and_no_live_session;
    #[test] fn sto_9_delete_expired_challenges_deletes_at_most_the_limit_and_no_open_challenge;
    #[test] fn sto_9_delete_expired_counters_deletes_at_most_the_limit_and_no_counter_in_its_window;
    #[test] fn sto_9_list_deleted_users_gives_at_most_the_limit_after_the_cursor;
    #[test] fn sto_9_purge_deleted_user_deletes_only_a_user_deleted_before_the_time;
}

// The cases of `CredentialStore` run only with the credentials feature (STO-2).
#[cfg(feature = "credentials")]
pqauth_testkit::credential_conformance! { harness;
    #[test] fn crd_1_create_pending_sign_up_then_find_gives_both_rows;
    #[test] fn sto_18_a_pending_sign_up_with_null_columns_reads_back_with_none;
    #[test] fn sto_3_a_pending_sign_up_with_a_duplicate_secret_digest_writes_nothing;
    #[test] fn crd_4_expire_pending_sign_ups_ends_the_challenges_of_the_address_only;
    #[test] fn crd_4_replace_pending_sign_up_leaves_only_the_newest_token_of_the_address_active;
    #[test] fn crd_4_concurrent_replacements_of_one_address_leave_one_active_token;
    #[test] fn crd_4_find_newest_pending_sign_up_gives_the_row_of_the_last_replacement;
    #[test] fn crd_4_renew_pending_sign_up_replaces_only_the_newest_open_sign_up;
    #[test] fn crd_4_renew_pending_sign_up_writes_nothing_when_an_account_has_the_address;
    #[test] fn crd_4_renew_verification_link_needs_the_same_address_that_is_not_verified;
    #[test] fn crd_1_find_user_by_email_compares_the_lowercase_form;
    #[test] fn sto_19_find_user_by_email_gives_none_for_a_deleted_user;
    #[test] fn sto_3_create_user_with_password_writes_the_user_and_its_password;
    #[test] fn sto_18_a_password_with_null_columns_reads_back_with_none;
    #[test] fn sto_3_a_user_with_password_and_a_duplicate_address_writes_nothing;
    #[test] fn sto_19_find_password_gives_none_for_a_deleted_user;
    #[test] fn cry_3_count_passwords_with_pepper_version_counts_the_rows_of_the_version;
    #[test] fn sto_14_deleting_the_principal_deletes_the_password;
    #[test] fn crd_6_create_password_writes_only_a_first_password;
    #[test] fn ses_11_require_password_reset_keeps_the_first_mark;
    #[test] fn cry_9_rehash_password_replaces_only_the_expected_hash;
    #[test] fn crd_5_find_user_challenge_gives_the_challenge_of_a_live_user;
    #[test] fn crd_4_mark_email_verified_keeps_an_earlier_time;
    #[test] fn ses_11_mark_email_verified_gives_false_when_it_changes_no_row;
    #[test] fn crd_5_replace_password_replaces_the_row_of_the_user;
    #[test] fn crd_6_replace_unchanged_password_needs_the_hash_that_the_flow_read;
    #[test] fn crd_5_complete_password_reset_claims_the_link_and_revokes_the_user;
    #[test] fn crd_5_complete_password_reset_writes_a_first_password;
    #[test] fn ses_11_each_batch_with_a_deny_marks_a_claimed_challenge_after_its_expiry;
    #[test] fn crd_5_a_complete_password_reset_that_fails_writes_no_row;
    #[test] fn crd_6_complete_password_change_writes_the_password_and_revokes_the_other_sessions;
    #[test] fn crd_6_complete_first_password_writes_the_password_and_revokes_the_other_sessions;
    #[test] fn crd_5_replace_user_challenge_leaves_one_open_challenge_of_the_user_and_purpose;
    #[test] fn crd_5_end_reset_links_ends_the_reset_links_of_the_user_only;
    #[test] fn crd_5_complete_password_reset_ends_each_other_reset_link_of_the_user;
    #[test] fn adm_4_complete_password_reset_verifies_the_address;
    #[test] fn adm_4_complete_first_password_ends_each_open_reset_link_of_the_user;
    #[test] fn crd_1_find_deleted_user_by_email_gives_only_a_deleted_user;
    #[test] fn crd_6_create_email_change_then_find_gives_the_change_from_each_link;
    #[test] fn crd_6_answer_email_change_applies_the_change_after_both_links;
    #[test] fn crd_6_answer_email_change_with_a_taken_address_writes_no_row;
    #[test] fn crd_6_cancel_email_change_ends_the_two_links_of_the_user_only;
    #[test] fn crd_6_answer_email_change_ends_each_open_reset_link_of_the_user;
    #[test] fn crd_6_answer_email_change_marks_each_sign_in_challenge_of_the_user;
    #[test] fn crd_6_answer_email_change_ends_each_open_verification_link_of_the_user;
    #[test] fn pwl_1_answer_email_change_ends_each_email_sign_in_of_the_user;
    #[test] fn pwl_1_a_password_change_ends_each_email_sign_in_of_the_user;
    #[test] fn sto_19_count_purge_counts_the_rows_of_each_table_for_a_deleted_user_only;
}

// The cases of `PasswordlessStore` run only with the passwordless feature (STO-2).
#[cfg(feature = "passwordless")]
pqauth_testkit::passwordless_conformance! { harness;
    #[test] fn pwl_1_replace_email_sign_in_then_find_gives_both_rows;
    #[test] fn sto_18_an_email_sign_in_with_null_columns_reads_back_with_none;
    #[test] fn pwl_1_find_email_sign_in_gives_none_for_a_challenge_with_no_flow_row;
    #[test] fn sto_3_an_email_sign_in_with_a_duplicate_secret_digest_writes_nothing;
    #[test] fn pwl_1_replace_email_sign_in_leaves_only_the_newest_challenge_of_the_address_active;
    #[test] fn pwl_1_concurrent_replacements_of_one_address_leave_one_active_challenge;
    #[test] fn pwl_1_a_replaced_challenge_cannot_be_claimed_at_an_earlier_time;
    #[test] fn ses_11_deny_sign_ins_marks_each_email_sign_in_of_the_user;
    #[test] fn pwl_1_deny_email_sign_ins_marks_only_the_email_sign_ins_of_the_user;
    #[test] fn pwl_1_ses_11_deny_email_sign_ins_marks_a_claimed_challenge_after_its_expiry;
    #[test] fn ses_11_delete_user_ends_the_email_sign_ins_of_the_user;
    #[test] fn sto_19_find_email_sign_in_gives_none_for_a_deleted_user;
    #[test] fn sto_14_deleting_the_challenge_deletes_the_email_sign_in;
    #[test] fn cry_7_the_kernel_claims_and_counts_an_email_sign_in_challenge;
    #[test] fn pwl_1_find_user_by_email_compares_the_lowercase_form;
    #[test] fn pwl_3_mark_email_verified_keeps_an_earlier_time;
    #[test] fn pwl_1_mark_email_verified_needs_the_address_of_the_challenge;
    #[test] fn pwl_3_find_deleted_user_by_email_gives_only_a_deleted_user;
    #[test] fn sto_19_count_purge_counts_the_email_sign_ins_of_a_deleted_user;
    #[test] fn pwl_7_replace_handoff_then_find_gives_the_source_session;
    #[test] fn pwl_7_a_new_code_replaces_the_earlier_code_of_the_session;
    #[test] fn pwl_7_concurrent_requests_of_one_session_leave_one_open_code;
    #[test] fn pwl_7_a_code_needs_a_valid_source_session;
    #[test] fn pwl_7_find_handoff_gives_only_an_open_code;
    #[test] fn pwl_7_find_handoff_gives_none_without_a_valid_source_session;
    #[test] fn pwl_7_an_exchange_writes_the_session_one_time;
    #[test] fn pwl_7_concurrent_exchanges_give_one_session;
    #[test] fn pwl_7_an_exchange_without_a_valid_source_session_writes_nothing;
    #[test] fn pwl_7_an_exchange_after_the_expiry_of_the_code_writes_nothing;
    #[test] fn sto_3_an_exchange_with_a_duplicate_token_digest_keeps_the_code;
    #[test] fn pwl_7_ses_11_a_deny_closes_the_code_and_keeps_the_session;
    #[test] fn sto_19_count_purge_counts_the_handoffs_of_a_deleted_user;
    #[test] fn ses_5_replace_step_up_then_find_gives_the_challenge_and_the_session;
    #[test] fn ses_5_a_sign_in_link_and_a_handoff_code_are_not_step_up_links;
    #[test] fn ses_5_a_new_step_up_link_ends_the_earlier_link_of_the_session;
    #[test] fn ses_5_concurrent_step_up_requests_of_one_session_leave_one_link;
    #[test] fn ses_5_a_step_up_link_needs_a_valid_session_and_the_verified_address;
    #[test] fn ses_5_a_step_up_completion_rotates_the_token_one_time;
    #[test] fn ses_5_concurrent_step_up_completions_rotate_one_time;
    #[test] fn ses_5_a_step_up_completion_that_does_not_apply_writes_nothing;
    #[test] fn ses_5_a_step_up_completion_after_the_end_of_the_session_writes_nothing;
    #[test] fn ses_5_ses_11_a_deny_ends_the_step_up_link_and_keeps_the_session;
    #[test] fn ses_5_a_change_of_the_address_and_a_deletion_end_the_step_up_link;
    #[test] fn sto_19_count_purge_counts_the_step_up_links_of_a_deleted_user;
    #[test] fn tfa_6_a_new_sign_in_code_replaces_the_earlier_code_of_the_challenge;
    #[test] fn tfa_6_a_sign_in_code_needs_an_open_challenge_and_the_verified_address;
    #[test] fn tfa_6_concurrent_codes_of_one_sign_in_leave_one_code;
    #[test] fn tfa_6_the_cleanup_of_a_challenge_deletes_its_code;
    #[test] fn tfa_6_a_new_step_up_code_ends_the_earlier_code_of_the_session;
    #[test] fn tfa_6_a_step_up_code_and_a_step_up_link_stay_separate;
    #[test] fn tfa_6_concurrent_step_up_codes_of_one_session_leave_one_code;
    #[test] fn tfa_6_a_step_up_code_needs_a_valid_session_and_the_verified_address;
    #[test] fn tfa_6_a_deny_a_new_address_and_a_deletion_end_the_step_up_code;
    #[test] fn sto_19_count_purge_counts_the_second_factor_codes_of_a_deleted_user;
}

// These cases must have the passwordless feature and the credentials feature (STO-2).
#[cfg(all(feature = "credentials", feature = "passwordless"))]
pqauth_testkit::handoff_password_conformance! { harness;
    #[test] fn pwl_7_a_password_change_closes_the_code_of_the_kept_session;
    #[test] fn pwl_7_a_first_password_closes_the_code_of_the_kept_session;
    #[test] fn pwl_7_a_password_reset_closes_the_code_of_the_user;
    #[test] fn ses_5_each_password_batch_ends_the_step_up_link;
    #[test] fn tfa_6_each_password_batch_ends_the_step_up_code;
}

// The cases of `TwoFactorStore` run only with the two-factor feature (STO-2).
#[cfg(feature = "two-factor")]
pqauth_testkit::two_factor_conformance! { harness;
    #[test] fn tfa_3_write_pending_totp_then_find_gives_the_same_row;
    #[test] fn tfa_3_write_pending_totp_replaces_only_a_pending_factor;
    #[test] fn tfa_3_activate_totp_needs_a_pending_factor_that_did_not_expire;
    #[test] fn tfa_3_accept_totp_step_refuses_a_used_or_earlier_step;
    #[test] fn tfa_3_activate_and_accept_need_the_examined_enrollment;
    #[test] fn cry_3_activate_and_accept_write_the_sealed_secret_of_the_row;
    #[test] fn cry_3_accept_totp_step_keeps_a_secret_under_a_newer_key_version;
    #[test] fn cry_3_count_totp_with_key_version_counts_the_rows_of_the_version;
    #[test] fn cry_3_count_recovery_codes_with_key_version_counts_the_unused_codes_of_the_version;
    #[test] fn tfa_3_concurrent_accepts_of_one_step_give_one_success;
    #[test] fn tfa_4_use_recovery_code_uses_a_code_one_time;
    #[test] fn tfa_4_concurrent_uses_of_one_code_give_one_success;
    #[test] fn tfa_4_replace_recovery_codes_replaces_the_set_of_an_active_factor;
    #[test] fn tfa_4_each_write_of_the_codes_stores_each_column_of_each_code;
    #[test] fn tfa_4_an_empty_set_of_codes_writes_no_row;
    #[test] fn sto_3_a_set_with_a_duplicate_code_writes_nothing;
    #[test] fn tfa_4_concurrent_replacements_leave_one_set;
    #[test] fn tfa_8_delete_totp_deletes_the_factor_and_the_codes_of_the_user;
    #[test] fn tfa_8_delete_enrollment_deletes_only_the_active_factor_of_the_enrollment;
    #[test] fn sto_19_the_two_factor_rows_of_a_deleted_user_do_not_operate;
    #[test] fn sto_14_deleting_the_principal_deletes_the_two_factor_rows;
    #[test] fn sto_19_count_purge_counts_the_two_factor_rows;
    #[test] fn tfa_5_each_change_of_a_factor_ends_the_skips_of_the_user;
    #[test] fn tfa_5_a_call_that_changes_no_factor_keeps_the_skips;
    #[test] fn tfa_4_remove_factors_deletes_the_factors_and_ends_the_sign_ins_and_the_skips;
    #[test] fn tfa_4_remove_factors_with_no_active_factor_ends_no_sign_in;
    #[test] fn sto_19_remove_factors_refuses_a_deleted_and_an_unknown_user;
    #[test] fn tfa_3_import_totp_writes_an_active_factor_one_time;
    #[test] fn tfa_3_import_totp_that_fails_writes_nothing;
    #[test] fn tfa_3_concurrent_imports_give_one_success;
    #[test] fn pky_12_enable_passkey_factor_writes_the_choice_and_the_codes;
    #[test] fn pky_12_enable_passkey_factor_keeps_the_codes_of_an_active_totp_factor;
    #[test] fn pky_12_concurrent_enables_give_one_choice_and_one_set;
    #[test] fn pky_12_disable_passkey_factor_deletes_the_choice_and_the_last_codes;
    #[test] fn pky_12_the_codes_stay_while_the_user_has_one_of_the_two_factors;
    #[test] fn pky_12_replace_recovery_codes_accepts_the_choice;
    #[test] fn pky_12_remove_factors_removes_the_choice_and_the_totp_factor;
    #[test] fn pky_12_sto_19_the_choice_of_a_deleted_user_does_not_operate;
    #[test] fn pky_12_sto_19_count_purge_counts_the_choice_and_the_purge_deletes_it;
    #[test] fn pky_12_tfa_8_delete_totp_if_passkey_factor_needs_the_choice;
    #[test] fn pky_12_tfa_8_disable_passkey_factor_if_totp_needs_an_active_totp_factor;
    #[test] fn pky_12_tfa_8_concurrent_removals_of_the_two_factors_leave_one;
}

// The cases of `OAuthClientStore` run only with the oauth-client feature (STO-2).
#[cfg(feature = "oauth-client")]
pqauth_testkit::oauth_client_conformance! { harness;
    #[test] fn oac_1_create_flow_then_find_flow_gives_both_rows;
    #[test] fn sto_3_a_flow_that_breaks_a_constraint_writes_nothing;
    #[test] fn oac_5_a_link_flow_goes_away_with_its_session;
    #[test] fn ses_5_a_step_up_flow_has_its_session_and_goes_away_with_it;
    #[test] fn oac_1_exactly_one_of_n_concurrent_callbacks_claims_a_flow;
    #[test] fn oac_5_create_user_with_identity_then_find_gives_the_same_rows;
    #[test] fn oac_5_an_identity_is_unique_on_provider_and_subject;
    #[test] fn oac_5_concurrent_sign_ups_of_one_subject_write_one_identity;
    #[test] fn oac_5_link_identity_needs_the_session_of_the_user;
    #[test] fn oac_5_link_identity_needs_the_verified_address_of_the_user;
    #[test] fn oac_5_link_identity_refuses_the_verified_address_of_a_different_user;
    #[test] fn oac_5_a_link_of_an_identity_that_exists_is_a_constraint_error;
    #[test] fn oac_6_update_identity_replaces_the_address_the_tokens_and_the_scopes;
    #[test] fn oac_5_list_identities_gives_the_first_linked_identity_first;
    #[test] fn oac_5_delete_identity_deletes_one_identity_of_the_user;
    #[test] fn oac_5_delete_identity_needs_the_other_identity;
    #[test] fn oac_5_two_concurrent_deletes_leave_one_identity;
    #[test] fn oac_6_claim_refresh_gives_one_claim_until_its_end;
    #[test] fn oac_6_release_refresh_ends_only_the_claim_of_its_caller;
    #[test] fn oac_6_finish_refresh_never_replaces_newer_tokens;
    #[test] fn oac_6_a_sign_in_during_a_refresh_keeps_its_tokens;
    #[test] fn cry_3_count_sealed_with_key_version_counts_the_identities_and_the_flows;
    #[test] fn oac_6_delete_user_erases_the_tokens_and_hides_the_identities;
    #[test] fn oac_5_the_finds_by_address_tell_a_live_user_from_a_deleted_user;
    #[test] fn sto_14_deleting_the_principal_deletes_the_identities;
    #[test] fn sto_19_count_purge_counts_the_rows_of_the_provider_sign_in;
    #[test] fn sto_9_the_cleanup_deletes_the_flow_of_an_expired_challenge;
    #[test] fn oac_14_find_id_token_challenge_gives_the_challenge_of_its_digest;
}

// The cases of `TokenStore` run only with the tokens feature (STO-2).
#[cfg(feature = "tokens")]
pqauth_testkit::tokens_conformance! { harness;
    #[test] fn cry_4_insert_active_signing_key_then_list_gives_the_same_row;
    #[test] fn cry_13_an_external_key_reads_back_with_no_seed;
    #[test] fn cry_4_only_one_key_can_be_active;
    #[test] fn tok_2_insert_published_signing_key_needs_the_expected_active_key;
    #[test] fn tok_2_activate_signing_key_changes_the_two_keys_in_one_batch;
    #[test] fn tok_2_activate_signing_key_with_no_active_key_makes_the_published_key_active;
    #[test] fn tok_2_revoke_signing_key_retires_a_key_in_each_state_one_time;
    #[test] fn cry_4_retire_signing_keys_retires_only_the_keys_past_their_time;
    #[test] fn cry_3_reseal_signing_key_needs_the_expected_key_version;
    #[test] fn cry_3_count_signing_keys_with_key_version_counts_the_seeds_of_the_version;
    #[test] fn tok_2_concurrent_first_keys_leave_one_active_key;
    #[test] fn tok_2_concurrent_rotations_leave_one_published_key;
    #[test] fn tok_2_concurrent_activations_give_one_success;
    #[test] fn tok_2_an_activation_and_a_revocation_at_the_same_time_leave_no_revoked_key;
}

#[cfg(feature = "oauth-provider")]
pqauth_testkit::oauth_provider_conformance! { harness;
    #[test] fn oap_11_create_client_then_find_client_gives_the_same_client;
    #[test] fn sto_18_a_client_and_a_resource_with_null_columns_read_back_with_none;
    #[test] fn oap_11_create_client_refuses_a_duplicate_and_writes_nothing;
    #[test] fn oap_11_create_client_with_an_unknown_resource_writes_nothing;
    #[test] fn oap_11_a_client_and_a_resource_with_the_longest_values_read_back_the_same;
    #[test] fn api_8_list_clients_gives_each_client_one_time_across_pages;
    #[test] fn oap_11_update_client_replaces_each_value_and_each_list;
    #[test] fn oap_11_update_client_with_a_stale_read_writes_nothing;
    #[test] fn oap_11_update_client_compares_each_column_and_each_entry;
    #[test] fn oap_11_update_client_with_an_unknown_resource_writes_nothing;
    #[test] fn oap_11_update_client_after_the_removal_of_its_resource_gives_stale;
    #[test] fn oap_11_update_client_with_a_different_identifier_changes_only_the_seen_client;
    #[test] fn arc_6_exactly_one_of_n_concurrent_updates_of_a_client_wins;
    #[test] fn oap_11_rotate_client_secret_replaces_the_secret;
    #[test] fn oap_11_rotate_client_secret_refuses_a_stale_read_and_a_public_client;
    #[test] fn oap_11_rotate_client_secret_refuses_the_digest_of_a_different_client;
    #[test] fn arc_6_exactly_one_of_n_concurrent_rotations_wins;
    #[test] fn oap_11_an_update_of_a_client_keeps_its_secret;
    #[test] fn sto_14_delete_client_deletes_each_child_row_and_keeps_the_other_clients;
    #[test] fn oap_11_create_resource_then_find_resource_gives_the_same_resource;
    #[test] fn oap_11_two_resources_cannot_have_the_same_identifier;
    #[test] fn api_8_list_resources_gives_each_resource_one_time_across_pages;
    #[test] fn oap_11_update_resource_replaces_each_value_and_the_scopes;
    #[test] fn oap_11_update_resource_with_a_stale_read_writes_nothing;
    #[test] fn oap_11_update_resource_compares_each_column_and_each_scope;
    #[test] fn oap_11_update_resource_with_a_different_identifier_changes_only_the_seen_resource;
    #[test] fn arc_6_exactly_one_of_n_concurrent_updates_of_a_resource_wins;
    #[test] fn sto_14_delete_resource_deletes_its_scopes_and_its_link_to_each_client;
    #[test] fn oap_11_a_concurrent_removal_of_a_resource_leaves_no_link_to_it;
    #[test] fn oap_7_create_authorization_request_then_find_gives_the_same_request;
    #[test] fn oap_7_a_request_with_an_unknown_client_or_resource_writes_nothing;
    #[test] fn oap_7_a_consumed_request_reads_back_until_the_cleanup;
    #[test] fn oap_7_the_cleanup_deletes_the_request_and_the_code_of_a_challenge;
    #[test] fn oap_7_the_purge_of_a_user_deletes_the_codes_of_its_challenges;
    #[test] fn oap_11_find_resource_by_identifier_compares_the_exact_text;
    #[test] fn oap_7_approve_request_consumes_the_request_and_writes_the_code;
    #[test] fn oap_7_approve_request_writes_one_consent_and_adds_scopes_to_it;
    #[test] fn oap_7_approve_request_examines_the_consent_again;
    #[test] fn oap_7_approve_request_examines_the_consent_of_a_code_with_no_scope;
    #[test] fn oap_7_approve_request_uses_only_the_consent_of_its_user_client_and_resource;
    #[test] fn oap_7_approve_request_gives_no_code_at_the_absolute_limit_of_the_session;
    #[test] fn oap_7_approve_request_gives_no_code_if_the_request_or_the_session_is_gone;
    #[test] fn oap_7_approve_request_with_a_stale_client_or_resource_writes_nothing;
    #[test] fn arc_6_exactly_one_of_n_concurrent_approvals_of_a_request_wins;
    #[test] fn oap_7_concurrent_decisions_give_one_consent_with_all_the_scopes;
    #[test] fn oap_7_a_code_is_gone_with_its_session_and_the_consent_stays;
    #[test] fn api_8_list_consents_gives_each_consent_of_the_user_one_time_across_pages;
    #[test] fn oap_7_delete_consent_deletes_the_open_codes_of_the_same_resource;
    #[test] fn sto_14_delete_consent_keeps_the_challenge_of_a_code_whose_session_ended;
    #[test] fn sto_19_delete_consent_finds_no_consent_of_a_deleted_user;
    #[test] fn sto_14_delete_client_and_delete_resource_delete_the_authorizations;
    #[test] fn sto_19_count_purge_counts_the_codes_and_the_consents_of_the_user;
    #[test] fn oap_12_exchange_code_writes_the_grant_and_its_tokens;
    #[test] fn oap_12_exchange_code_with_a_changed_row_writes_nothing;
    #[test] fn oap_12_exchange_code_needs_a_live_session_and_user;
    #[test] fn sto_19_an_exchange_needs_the_live_user_of_the_grant;
    #[test] fn oap_12_a_duplicate_token_digest_writes_nothing;
    #[test] fn arc_6_exactly_one_of_n_concurrent_exchanges_of_a_code_wins;
    #[test] fn oap_2_refresh_grant_rotates_the_token;
    #[test] fn oap_12_refresh_grant_refuses_an_expired_token;
    #[test] fn oap_2_refresh_grant_accepts_one_repeated_request;
    #[test] fn oap_2_refresh_grant_refuses_a_repeated_request_with_an_expired_successor;
    #[test] fn arc_6_exactly_one_of_n_concurrent_uses_of_a_refresh_token_wins;
    #[test] fn oap_12_refresh_grant_with_a_changed_row_writes_nothing;
    #[test] fn oap_7_delete_consent_deletes_the_grants_of_the_same_resource;
    #[test] fn oap_7_a_grant_with_no_scope_needs_its_consent;
    #[test] fn oap_7_refresh_grant_needs_each_scope_of_the_grant_in_the_consent;
    #[test] fn oap_2_refresh_grant_refuses_a_repeated_request_with_a_token_of_a_different_grant;
    #[test] fn oap_7_delete_consent_keeps_the_grants_of_a_different_client;
    #[test] fn oap_12_create_client_token_writes_a_token_with_no_grant;
    #[test] fn oap_12_create_client_token_without_a_row_examines_the_parents;
    #[test] fn oap_13_each_token_keeps_the_time_of_its_creation;
    #[test] fn oap_13_delete_access_token_deletes_one_token_of_the_client;
    #[test] fn oap_13_find_user_profile_gives_the_columns_of_a_live_user;
    #[test] fn oap_13_a_change_of_the_profile_gives_the_time_of_the_change;
    #[test] fn oap_12_find_access_token_gives_only_a_token_that_operates;
    #[test] fn oap_12_a_grant_stops_with_its_session_and_with_its_user;
    #[test] fn oap_12_a_revocation_changes_only_its_grants;
    #[test] fn sto_14_delete_client_and_delete_resource_delete_the_grants;
    #[test] fn sto_9_the_cleanup_deletes_expired_tokens_and_ended_grants;
    #[test] fn cry_3_count_successor_key_version_counts_the_recent_uses;
    #[test] fn sto_19_count_purge_counts_the_grants_and_the_tokens_of_the_user;
    #[test] fn sto_14_a_revocation_finds_no_grant_of_an_ended_session;
    #[test] fn sto_14_count_successor_key_version_omits_an_ended_session;
    #[test] fn sto_14_the_cleanup_finds_no_row_of_an_ended_session;
    #[test] fn sto_14_count_purge_omits_the_grants_of_an_ended_session;
    #[test] fn sto_14_each_end_of_a_session_deletes_its_grants;
    #[test] fn sto_14_each_cascade_of_a_grant_leaves_no_token;
    #[test] fn sto_9_the_cleanup_deletes_the_tokens_that_expired_first;
    #[test] fn sto_9_the_cleanup_keeps_a_grant_that_is_newer_than_the_limit;
    #[test] fn oap_12_two_grants_cannot_have_the_same_code;
    #[test] fn oap_14_create_logout_request_then_find_gives_the_same_request;
    #[test] fn oap_14_a_logout_request_keeps_a_hint_of_an_ended_session;
    #[test] fn oap_14_confirm_logout_request_consumes_the_request_and_ends_the_session;
    #[test] fn oap_14_confirm_logout_request_of_a_closed_request_ends_no_session;
    #[test] fn oap_14_confirm_logout_request_of_a_deleted_client_ends_no_session;
    #[test] fn arc_6_exactly_one_of_n_concurrent_confirmations_of_a_logout_wins;
    #[test] fn sto_14_a_logout_request_is_gone_with_its_challenge_and_its_client;
    #[test] fn sto_19_a_purge_keeps_a_logout_request_with_no_session;
    #[test] fn oap_14_an_authorization_request_keeps_the_subject_of_its_hint;
}

#[cfg(feature = "api-keys")]
pqauth_testkit::api_keys_conformance! { harness;
    #[test] fn aky_1_create_api_key_then_each_find_gives_the_same_key;
    #[test] fn sto_18_a_key_with_null_columns_reads_back_with_none;
    #[test] fn aky_1_create_api_key_refuses_a_duplicate_and_writes_nothing;
    #[test] fn aky_1_create_api_key_stops_at_the_maximum_count_of_the_owner;
    #[test] fn aky_1_concurrent_creations_do_not_pass_the_maximum_count;
    #[test] fn sto_19_create_api_key_refuses_a_deleted_and_an_unknown_owner;
    #[test] fn aky_3_find_key_owner_gives_the_kind_of_a_live_principal;
    #[test] fn aky_3_a_principal_that_is_not_a_user_can_own_a_key;
    #[test] fn sto_19_no_function_gives_a_key_of_a_deleted_owner;
    #[test] fn sto_19_claim_expiry_notice_refuses_a_key_of_a_deleted_owner;
    #[test] fn aky_1_list_api_keys_gives_the_keys_of_the_owner_from_the_oldest;
    #[test] fn aky_1_touch_api_key_writes_only_when_the_last_use_is_old;
    #[test] fn aky_1_update_api_key_writes_only_the_given_fields;
    #[test] fn aky_1_update_api_key_refuses_an_expired_key_and_a_different_owner;
    #[test] fn aky_1_delete_api_key_deletes_the_key_of_the_owner_one_time;
    #[test] fn aky_1_count_active_api_keys_has_no_expired_key;
    #[test] fn aky_1_list_expiring_api_keys_gives_the_keys_that_must_get_a_notice;
    #[test] fn aky_1_list_expiring_api_keys_gives_batches_in_sequence;
    #[test] fn arc_6_exactly_one_of_n_concurrent_claims_of_a_notice_wins;
    #[test] fn aky_1_a_new_expiry_time_clears_the_mark_of_the_notice;
    #[test] fn sto_9_delete_expired_api_keys_deletes_the_old_keys_in_batches;
    #[test] fn sto_14_deleting_the_owner_deletes_the_keys;
    #[test] fn aky_3_deleting_the_creator_keeps_the_key_of_a_different_owner;
    #[test] fn sto_19_count_purge_counts_the_api_keys_and_their_scopes;
}

#[cfg(feature = "passkeys")]
pqauth_testkit::passkeys_conformance! { harness;
    #[test] fn pky_4_create_passkey_then_find_and_list_give_the_same_passkey;
    #[test] fn sto_18_a_passkey_with_null_columns_reads_back_with_none;
    #[test] fn sto_13_a_counter_of_32_bits_reads_back_exactly;
    #[test] fn pky_4_a_credential_that_exists_gives_its_own_result_and_writes_nothing;
    #[test] fn pky_4_concurrent_creations_of_one_credential_write_one_passkey;
    #[test] fn pky_4_create_passkey_stops_at_the_maximum_count_of_the_user;
    #[test] fn pky_4_a_credential_that_exists_gives_credential_taken_also_at_the_maximum;
    #[test] fn pky_4_concurrent_creations_do_not_pass_the_maximum_count;
    #[test] fn sto_3_a_passkey_that_breaks_a_constraint_writes_nothing;
    #[test] fn pky_4_a_passkey_with_more_than_16_transports_writes_nothing;
    #[test] fn sto_13_a_name_or_a_transport_with_a_nul_character_is_a_constraint_error;
    #[test] fn sto_3_an_incorrect_value_comes_before_each_other_result;
    #[test] fn sto_19_create_passkey_refuses_a_deleted_and_an_unknown_user;
    #[test] fn pky_4_list_passkeys_gives_the_passkeys_of_the_user_from_the_first;
    #[test] fn pky_4_rename_passkey_changes_only_a_passkey_of_the_user;
    #[test] fn pky_4_delete_passkey_deletes_a_passkey_of_the_user_and_its_transports;
    #[test] fn pky_4_a_counter_that_goes_forward_is_stored;
    #[test] fn pky_4_two_counters_at_zero_are_accepted;
    #[test] fn pky_4_a_counter_that_goes_back_is_not_stored;
    #[test] fn pky_4_concurrent_uses_with_one_counter_give_one_acceptance;
    #[test] fn pky_4_record_passkey_use_of_an_unknown_passkey_gives_not_found;
    #[test] fn sto_19_no_function_gives_or_changes_a_passkey_of_a_deleted_user;
    #[test] fn sto_14_deleting_the_principal_deletes_the_passkeys_and_their_transports;
    #[test] fn sto_19_count_purge_counts_the_passkeys_and_their_transports;
    #[test] fn pky_9_find_registration_challenge_gives_the_challenge_of_its_digest;
    #[test] fn sto_19_find_registration_challenge_gives_no_challenge_of_a_deleted_user;
    #[test] fn pky_9_register_passkey_claims_the_challenge_and_writes_the_passkey;
    #[test] fn pky_9_register_passkey_with_a_challenge_that_is_not_open_writes_nothing;
    #[test] fn pky_9_a_registration_that_writes_no_passkey_does_not_claim_the_challenge;
    #[test] fn pky_9_register_passkey_gives_the_results_in_the_sequence_of_the_trait;
    #[test] fn pky_10_find_sign_in_challenge_gives_the_challenge_of_its_digest;
    #[test] fn pky_12_find_factor_challenge_gives_the_challenge_of_its_digest;
    #[test] fn sto_19_find_factor_challenge_gives_no_challenge_of_a_deleted_user;
    #[test] fn pky_13_find_sign_up_challenge_gives_the_challenge_of_its_digest;
    #[test] fn pky_13_sign_up_with_passkey_claims_the_two_challenges_and_writes_the_user;
    #[test] fn pky_13_a_sign_up_with_a_challenge_that_is_not_open_writes_nothing;
    #[test] fn pky_13_an_existing_address_or_credential_writes_nothing_and_claims_nothing;
    #[test] fn pky_13_sign_up_with_passkey_gives_the_results_in_the_sequence_of_the_trait;
    #[test] fn pky_13_concurrent_sign_ups_with_one_link_create_one_user;
    #[test] fn pky_13_a_password_claim_and_a_passkey_sign_up_with_one_link_use_it_one_time;
    #[test] fn pky_13_one_challenge_as_the_link_and_as_the_challenge_writes_nothing;
    #[test] fn pky_10_delete_passkey_if_other_keeps_the_last_ml_dsa_passkey;
    #[test] fn pky_10_concurrent_deletions_of_the_last_two_ml_dsa_passkeys_keep_one;
    #[test] fn pky_14_delete_passkey_if_any_other_keeps_the_last_passkey;
    #[test] fn pky_14_concurrent_deletions_of_the_last_two_passkeys_keep_one;
    #[test] fn pky_11_revoke_deletes_the_new_passkeys_and_the_sessions_and_ends_the_open_challenges;
    #[test] fn sto_19_revoke_changes_nothing_for_a_deleted_user;
    #[test] fn pky_10_a_use_that_keeps_the_counter_writes_the_time_and_the_flag;
}
