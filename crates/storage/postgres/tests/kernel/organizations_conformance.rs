//! The conformance suite of `OrganizationStore` (QA-3, ORG-1, ORG-2, ORG-4).

use pqauth_core::ports::BoxFuture;
use pqauth_organizations::store::OWNER;
use pqauth_testkit::conformance::{InvitationFixture, OrganizationFixture};
use pqauth_types::{OrganizationId, Timestamp, UserId};

use crate::conformance::{Case, harness};

fn uuid(id: impl core::fmt::Display) -> sqlx::types::Uuid {
    id.to_string().parse().unwrap()
}

fn time(at: Timestamp) -> time::OffsetDateTime {
    time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(at.unix_micros()) * 1_000).unwrap()
}

impl OrganizationFixture for Case {
    fn insert_member<'a>(
        &'a self,
        organization: OrganizationId,
        user: UserId,
        roles: &'a [&'a str],
        at: Timestamp,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let id = uuid(organization);
            sqlx::query(include_str!("../../sql/organizations/member_create.sql"))
                .bind(id)
                .bind(uuid(user))
                .bind(time(at))
                .execute(&self.pool)
                .await
                .unwrap();
            let roles: Vec<String> = roles.iter().map(|role| (*role).to_owned()).collect();
            sqlx::query(include_str!(
                "../../sql/organizations/member_roles_create.sql"
            ))
            .bind(id)
            .bind(uuid(user))
            .bind(&roles)
            .execute(&self.pool)
            .await
            .unwrap();
            if roles.iter().any(|role| role == OWNER) {
                sqlx::query(include_str!(
                    "../../sql/organizations/owner_count_increase.sql"
                ))
                .bind(id)
                .execute(&self.pool)
                .await
                .unwrap();
            }
        })
    }

    fn owner_count(&self, organization: OrganizationId) -> BoxFuture<'_, Option<u64>> {
        Box::pin(async move {
            let count: Option<i64> = sqlx::query_scalar(include_str!(
                "../../sql/organizations/organization_lock.sql"
            ))
            .bind(uuid(organization))
            .fetch_optional(&self.pool)
            .await
            .unwrap();
            count.map(|count| u64::try_from(count).unwrap())
        })
    }
}

impl InvitationFixture for Case {
    fn member_source(
        &self,
        organization: OrganizationId,
        user: UserId,
    ) -> BoxFuture<'_, Option<String>> {
        Box::pin(async move {
            sqlx::query_scalar(
                "SELECT source FROM pqauth_memberships \
                 WHERE organization_id = $1 AND user_id = $2",
            )
            .bind(uuid(organization))
            .bind(uuid(user))
            .fetch_optional(&self.pool)
            .await
            .unwrap()
        })
    }
}

pqauth_testkit::organizations_conformance! { harness;
    #[test] fn org_1_create_organization_then_each_find_gives_the_same_organization;
    #[test] fn org_1_an_organization_with_no_logo_reads_back_with_none;
    #[test] fn org_4_create_organization_refuses_a_slug_that_exists;
    #[test] fn org_4_create_organization_stops_at_the_maximum_count_of_active_organizations;
    #[test] fn org_4_concurrent_creations_do_not_pass_the_maximum_count;
    #[test] fn org_4_concurrent_creations_with_one_slug_give_one_organization;
    #[test] fn sto_19_create_organization_refuses_a_deleted_and_an_unknown_user;
    #[test] fn org_1_a_user_who_is_not_a_member_finds_no_organization;
    #[test] fn api_8_list_organizations_gives_the_pages_in_sequence;
    #[test] fn api_8_list_members_gives_each_member_one_time_with_equal_times;
    #[test] fn org_1_the_list_and_the_count_do_not_have_a_deleted_user;
    #[test] fn org_1_list_owners_gives_only_the_active_owners;
    #[test] fn org_1_update_organization_writes_only_the_given_fields;
    #[test] fn org_4_update_organization_refuses_a_slug_that_exists;
    #[test] fn org_4_update_organization_refuses_a_caller_with_different_roles;
    #[test] fn org_4_update_member_replaces_the_roles;
    #[test] fn org_4_update_member_removes_the_member;
    #[test] fn org_4_update_member_refuses_roles_that_changed_after_the_read;
    #[test] fn org_4_update_member_compares_each_role_and_not_the_joined_names;
    #[test] fn org_4_update_member_changes_a_member_with_no_role;
    #[test] fn org_4_restore_organization_examines_only_its_own_owners;
    #[test] fn org_4_update_member_refuses_a_deleted_caller_member_and_organization;
    #[test] fn org_4_the_last_owner_cannot_lose_the_role_or_leave;
    #[test] fn org_4_two_demotions_at_the_same_time_leave_one_owner;
    #[test] fn org_4_a_demotion_and_a_leave_at_the_same_time_leave_one_owner;
    #[test] fn org_4_a_leave_and_the_deletion_of_the_other_owner_leave_one_owner;
    #[test] fn org_4_the_deletions_of_two_owners_at_the_same_time_leave_one_owner;
    #[test] fn org_4_delete_user_refuses_the_last_owner_and_writes_nothing;
    #[test] fn org_4_a_deleted_organization_does_not_stop_the_deletion_of_its_owner;
    #[test] fn org_4_the_deletion_the_restore_and_the_purge_of_a_user_change_the_count_one_time;
    #[test] fn sto_19_delete_organization_hides_it_and_restore_shows_it_again;
    #[test] fn sto_19_delete_organization_with_a_caller_examines_the_roles;
    #[test] fn sto_19_count_organization_purge_counts_each_table_of_a_deleted_organization;
    #[test] fn sto_19_purge_organization_deletes_only_a_deleted_organization_and_its_rows;
    #[test] fn sto_9_list_deleted_organizations_gives_batches_in_sequence;
    #[test] fn org_2_only_a_member_can_set_the_organization_of_a_session;
    #[test] fn org_2_the_organization_of_a_session_is_gone_while_the_membership_is_not_active;
    #[test] fn sto_14_deleting_the_user_deletes_the_memberships;
    #[test] fn sto_19_count_purge_counts_the_memberships_of_the_user;
}

pqauth_testkit::invitations_conformance! { harness;
    #[test] fn org_3_create_invitation_then_each_find_gives_the_same_invitation;
    #[test] fn org_3_create_invitation_refuses_only_the_verified_address_of_an_active_member;
    #[test] fn org_3_a_new_invitation_to_the_same_address_replaces_the_pending_one;
    #[test] fn org_3_create_invitation_stops_at_the_maximum_count_of_open_invitations;
    #[test] fn org_3_concurrent_creations_do_not_pass_the_maximum_count_of_open_invitations;
    #[test] fn org_3_concurrent_creations_to_one_address_leave_one_pending_invitation;
    #[test] fn org_3_create_invitation_refuses_an_inviter_with_different_roles;
    #[test] fn org_3_cancel_invitation_changes_only_a_pending_invitation;
    #[test] fn org_3_cancel_invitation_refuses_a_caller_with_different_roles;
    #[test] fn api_8_list_invitations_gives_the_pages_in_sequence;
    #[test] fn org_3_an_invitation_is_open_only_before_its_expiry_time;
    #[test] fn org_3_an_invitation_is_open_only_with_an_active_inviter_and_organization;
    #[test] fn api_8_list_open_invitations_gives_the_pages_of_one_address;
    #[test] fn org_3_accept_invitation_writes_the_member_and_closes_the_invitation;
    #[test] fn org_3_accept_invitation_counts_a_new_owner;
    #[test] fn org_3_accept_invitation_refuses_a_user_without_the_verified_address;
    #[test] fn org_3_accept_invitation_refuses_an_inviter_with_different_roles;
    #[test] fn org_3_accept_invitation_refuses_an_invitation_that_is_not_open;
    #[test] fn org_3_accept_invitation_refuses_a_deleted_user_inviter_and_organization;
    #[test] fn org_3_accept_invitation_keeps_the_roles_of_a_member;
    #[test] fn org_3_two_acceptances_at_the_same_time_give_one_member;
    #[test] fn org_3_reject_invitation_changes_only_an_open_invitation_to_the_user;
    #[test] fn org_3_reject_invitation_refuses_an_inviter_and_an_organization_that_are_not_active;
    #[test] fn sto_9_delete_expired_invitations_deletes_each_state_in_batches;
    #[test] fn sto_14_the_purge_of_the_inviter_keeps_the_invitation_with_no_inviter;
    #[test] fn sto_19_the_purge_plan_of_an_organization_counts_the_invitations_and_their_roles;
    #[test] fn sto_19_the_purge_plan_of_a_user_has_no_invitation;
}
