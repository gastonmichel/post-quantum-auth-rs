//! The counter cases of the conformance suite on D1 (STO-8, QA-3), with no change of a case.

use crate::kernel::cases;

cases! { qa_3_d1_runs_each_case_of_the_counter_suite, COUNTER_CASES;
    sto_8_increment_counts_in_the_window_and_gives_the_time_that_remains,
    sto_8_concurrent_increments_give_each_count_one_time,
    sto_8_a_value_stays_until_it_expires_and_delete_removes_it,
    sto_8_a_selected_write_deletes_a_maximum_of_100_expired_rows,
}
