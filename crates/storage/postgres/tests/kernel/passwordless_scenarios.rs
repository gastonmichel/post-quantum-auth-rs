//! The scenarios of the passwordless feature on Postgres (QA-4).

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

pqauth_testkit::passwordless_scenarios! { harness;
    #[test] fn pwl_1_scenario_the_link_signs_in_a_known_user;
    #[test] fn pwl_1_scenario_a_new_request_closes_the_earlier_link;
    #[test] fn pwl_3_scenario_the_code_signs_up_a_new_user;
    #[test] fn pwl_7_scenario_a_handoff_gives_a_session_to_a_second_client;
    #[test] fn ses_5_scenario_an_email_link_makes_a_session_fresh;
}
