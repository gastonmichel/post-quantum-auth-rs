//! The routes of the test Worker, and the list of its tests.

use std::future::Future;
use std::pin::Pin;

use worker::{D1Database, Env, Request, Response, Result, event};

use crate::check::Check;
use crate::{applied, batches, facts, races};

/// What each test gets.
pub(crate) struct Context {
    pub(crate) env: Env,
    /// The number of the test. The binding of its database is `DB_<index>`.
    pub(crate) index: usize,
    pub(crate) db: D1Database,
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
};

/// `/tests` gives the names of the tests. `/tests/<name>` runs one test. The status 500 is a
/// failure, and the body is its text. `/call/<index>/<operation>/<number>` is for `races`.
#[event(fetch)]
async fn fetch(request: Request, env: Env, _: worker::Context) -> Result<Response> {
    let path = request.path();
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    let found = match parts.as_slice() {
        ["tests"] => {
            let names: Vec<&str> = TESTS.iter().map(|(name, _)| *name).collect();
            Ok(names.join("\n"))
        }
        ["tests", name] => match TESTS.iter().enumerate().find(|(_, test)| test.0 == *name) {
            Some((index, (_, run))) => {
                let db = env.d1(&format!("DB_{index}"))?;
                run(Context { env, index, db })
                    .await
                    .map(|()| "ok".to_owned())
            }
            None => return Response::error("no such test", 404),
        },
        ["call", index, operation, number] => {
            let db = env.d1(&format!("DB_{index}"))?;
            races::call(&db, operation, number.parse().unwrap_or(0)).await
        }
        _ => return Response::error("no such route", 404),
    };
    match found {
        Ok(text) => Response::ok(text),
        Err(text) => Response::error(text, 500),
    }
}
