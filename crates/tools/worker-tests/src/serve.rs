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
use crate::{applied, batches, facts, lists, races, service, two_factor};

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
