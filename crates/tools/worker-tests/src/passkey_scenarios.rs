//! The scenarios of the passkeys feature on D1 (QA-4, QA-11 layer 5), with no change of a
//! scenario.
//!
//! The SQLite store and the Postgres store run the same lists with the macros of the testkit.

use pqauth_store_d1::D1Store;

use crate::applied::migrate;
use crate::check::{Check, equal};
use crate::database::message;
use crate::serve::{Context, database};

/// Makes the tables of the test, and gives a store on them.
async fn store(context: &Context) -> Check<D1Store> {
    migrate(&context.db).await?;
    database(&context.env, context.index)
        .map(D1Store::new)
        .map_err(message)
}

/// Makes a test of each scenario of the list `$list`, and the test `$all`, which shows that no
/// scenario of the list is missing. A scenario that fails panics, and the runtime gives the
/// failure.
macro_rules! scenarios {
    ($all:ident, $list:ident; $($name:ident),* $(,)?) => {
        $(
            pub(crate) async fn $name(context: Context) -> Check {
                pqauth_testkit::scenarios::$name(store(&context).await?).await;
                Ok(())
            }
        )*

        pub(crate) async fn $all(_: Context) -> Check {
            let mut found = vec![$(stringify!($name)),*];
            let mut expected = pqauth_testkit::scenarios::$list.to_vec();
            found.sort_unstable();
            expected.sort_unstable();
            equal(&found, &expected)
        }
    };
}

scenarios! { qa_4_d1_runs_each_scenario_of_the_passkeys_feature, PASSKEYS_SCENARIOS;
    pky_9_scenario_a_passkey_is_registered_listed_renamed_and_deleted,
    pky_10_scenario_a_passkey_signs_in_and_the_last_passkey_stays,
    pky_10_scenario_a_different_browser_gets_wrong_browser_and_the_challenge_stays,
}

scenarios! { qa_4_d1_runs_each_scenario_of_a_passkey_as_a_second_factor, PASSKEY_FACTOR_SCENARIOS;
    pky_12_scenario_a_passkey_is_the_second_factor_and_does_a_step_up,
    pky_13_scenario_a_passkey_signs_up_and_only_the_same_browser_gets_a_session,
    pky_11_scenario_a_deny_after_a_completed_sign_in_deletes_the_new_passkey,
    pky_14_scenario_a_classical_passkey_is_only_a_second_factor,
}
