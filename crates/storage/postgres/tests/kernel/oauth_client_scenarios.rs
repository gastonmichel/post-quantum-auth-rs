//! The scenarios of the sign-in with a provider on Postgres (QA-4).

use core::future::Future;

use pqauth_store_postgres::PgStore;

use crate::support::{TestDatabase, run};

/// Runs a scenario on a new copy of the migrated template.
fn harness<F: Future<Output = ()>>(case: impl FnOnce(PgStore) -> F) {
    let database = TestDatabase::migrated("pwl");
    run(async {
        let pool = database.pool().await;
        case(PgStore::new(pool)).await;
    });
}

pqauth_testkit::oauth_client_scenarios! { harness;
    #[test] fn oac_1_scenario_a_provider_signs_up_and_signs_in;
    #[test] fn oac_5_scenario_link_and_two_unlinks_at_the_same_time;
    #[test] fn oac_5_scenario_two_first_sign_ins_at_the_same_time;
    #[test] fn oac_6_scenario_two_refreshes_at_the_same_time;
    #[test] fn ses_5_scenario_a_provider_makes_a_session_fresh;
}
