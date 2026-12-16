//! The conformance suite of `AdminStore` (QA-3, ADM-1, ADM-2).

use crate::conformance::harness;

pqauth_testkit::admin_conformance! { harness;
    #[test] fn adm_1_set_global_roles_replaces_the_roles;
    #[test] fn adm_1_a_deleted_user_has_no_global_role;
    #[test] fn adm_1_a_change_with_roles_that_changed_after_the_read_writes_nothing;
    #[test] fn adm_1_a_change_of_a_deleted_user_or_by_a_deleted_administrator_writes_nothing;
    #[test] fn adm_1_a_change_by_a_banned_administrator_writes_nothing;
    #[test] fn adm_1_adm_4_a_change_of_a_user_who_changed_after_the_read_writes_nothing;
    #[test] fn adm_1_two_role_changes_at_the_same_time_write_one_time;
    #[test] fn adm_1_find_any_user_gives_the_roles_the_ban_and_the_time_of_the_deletion;
    #[test] fn adm_1_the_list_gives_the_pages_in_sequence_and_only_the_users_who_are_not_deleted;
    #[test] fn adm_1_the_pages_of_the_list_have_the_filter;
    #[test] fn adm_1_each_filter_of_the_list_is_also_a_filter_of_the_count;
    #[test] fn adm_1_the_filter_for_the_address_has_no_special_character;
    #[test] fn adm_1_update_user_changes_only_the_given_fields;
    #[test] fn adm_1_update_user_with_an_address_has_the_effects_of_set_user_email;
    #[test] fn adm_1_update_user_refuses_the_address_of_a_different_user;
    #[test] fn adm_2_ban_user_deletes_the_sessions_and_ends_the_open_sign_ins;
    #[test] fn adm_2_a_second_ban_replaces_the_first_ban;
    #[test] fn adm_2_a_ban_stops_at_its_end_time;
    #[test] fn adm_2_unban_user_deletes_only_a_ban_in_effect;
    #[test] fn sto_14_the_purge_of_an_administrator_keeps_the_ban;
    #[test] fn sto_14_the_purge_of_a_user_deletes_the_roles_and_the_ban;
    #[test] fn sto_19_count_purge_counts_the_roles_and_the_ban;
    #[test] fn adm_4_find_user_id_by_email_gives_only_an_active_user;
    #[test] fn adm_4_find_deleted_user_id_by_email_gives_only_a_deleted_user;
    #[test] fn adm_4_create_account_writes_the_user_the_roles_and_the_link;
    #[test] fn adm_4_a_create_account_that_fails_writes_nothing;
    #[test] fn adm_4_create_account_by_an_administrator_who_changed_writes_nothing;
    #[test] fn adm_4_two_create_accounts_at_the_same_time_write_one_user;
}
