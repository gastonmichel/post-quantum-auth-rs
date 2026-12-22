//! The cases of the organizations and of the invitations on D1 (QA-3), with no change of a case.
//! Then the calls of `OrganizationStore` and `InvitationStore` at the same time (ORG-2, ORG-3,
//! ORG-4, STO-3). Each call is a different request to the Worker. The tests of the SQLite store in
//! `crates/storage/sqlite/tests/kernel/organization_races.rs` give the same results.

use std::collections::BTreeMap;

use pqauth_core::ports::BoxFuture;
use pqauth_core::session::SessionStore as _;
use pqauth_core::store::{Committed, StoreError};
use pqauth_core::user::UserStore as _;
use pqauth_organizations::store::{
    Acceptance, Answered, Authority, InvitationStatus, InvitationStore as _, Invited, MemberUpdate,
    NewInvitation, OrganizationChanges, OrganizationStore as _, StoredOrganization,
};
use pqauth_store_d1::D1Store;
use pqauth_store_sqlite::list::{List, Statement, Value};
use pqauth_testkit::conformance::{ConformanceStore as _, InvitationFixture, OrganizationFixture};
use pqauth_types::{Email, InvitationId, OrganizationId, Timestamp, UserId};
use worker::D1Database;

use crate::check::{Check, equal};
use crate::database::{Value as Parameter, query};
use crate::kernel::{Case, cases, statement};
use crate::kernel_races::{
    REQUESTS, at, digest, given, one_of, session, session_id, text, user, user_id,
};
use crate::races::race_of;
use crate::serve::Context;

cases! { qa_3_d1_runs_each_case_of_the_organizations_suite, ORGANIZATIONS_CASES;
    org_1_create_organization_then_each_find_gives_the_same_organization,
    org_1_an_organization_with_no_logo_reads_back_with_none,
    org_4_create_organization_refuses_a_slug_that_exists,
    org_4_create_organization_stops_at_the_maximum_count_of_active_organizations,
    org_4_concurrent_creations_do_not_pass_the_maximum_count,
    org_4_concurrent_creations_with_one_slug_give_one_organization,
    sto_19_create_organization_refuses_a_deleted_and_an_unknown_user,
    org_1_a_user_who_is_not_a_member_finds_no_organization,
    api_8_list_organizations_gives_the_pages_in_sequence,
    api_8_list_members_gives_each_member_one_time_with_equal_times,
    org_1_the_list_and_the_count_do_not_have_a_deleted_user,
    org_1_list_owners_gives_only_the_active_owners,
    org_1_update_organization_writes_only_the_given_fields,
    org_4_update_organization_refuses_a_slug_that_exists,
    org_4_update_organization_refuses_a_caller_with_different_roles,
    org_4_update_member_replaces_the_roles,
    org_4_update_member_removes_the_member,
    org_4_update_member_refuses_roles_that_changed_after_the_read,
    org_4_update_member_compares_each_role_and_not_the_joined_names,
    org_4_update_member_changes_a_member_with_no_role,
    org_4_restore_organization_examines_only_its_own_owners,
    org_4_update_member_refuses_a_deleted_caller_member_and_organization,
    org_4_the_last_owner_cannot_lose_the_role_or_leave,
    org_4_two_demotions_at_the_same_time_leave_one_owner,
    org_4_a_demotion_and_a_leave_at_the_same_time_leave_one_owner,
    org_4_a_leave_and_the_deletion_of_the_other_owner_leave_one_owner,
    org_4_the_deletions_of_two_owners_at_the_same_time_leave_one_owner,
    org_4_delete_user_refuses_the_last_owner_and_writes_nothing,
    org_4_a_deleted_organization_does_not_stop_the_deletion_of_its_owner,
    org_4_the_deletion_the_restore_and_the_purge_of_a_user_change_the_count_one_time,
    sto_19_delete_organization_hides_it_and_restore_shows_it_again,
    sto_19_delete_organization_with_a_caller_examines_the_roles,
    sto_19_count_organization_purge_counts_each_table_of_a_deleted_organization,
    sto_19_purge_organization_deletes_only_a_deleted_organization_and_its_rows,
    sto_9_list_deleted_organizations_gives_batches_in_sequence,
    org_2_only_a_member_can_set_the_organization_of_a_session,
    org_2_the_organization_of_a_session_is_gone_while_the_membership_is_not_active,
    sto_14_deleting_the_user_deletes_the_memberships,
    sto_19_count_purge_counts_the_memberships_of_the_user,
}

cases! { qa_3_d1_runs_each_case_of_the_invitations_suite, INVITATIONS_CASES;
    org_3_create_invitation_then_each_find_gives_the_same_invitation,
    org_3_create_invitation_refuses_only_the_verified_address_of_an_active_member,
    org_3_a_new_invitation_to_the_same_address_replaces_the_pending_one,
    org_3_create_invitation_stops_at_the_maximum_count_of_open_invitations,
    org_3_concurrent_creations_do_not_pass_the_maximum_count_of_open_invitations,
    org_3_concurrent_creations_to_one_address_leave_one_pending_invitation,
    org_3_create_invitation_refuses_an_inviter_with_different_roles,
    org_3_cancel_invitation_changes_only_a_pending_invitation,
    org_3_cancel_invitation_refuses_a_caller_with_different_roles,
    api_8_list_invitations_gives_the_pages_in_sequence,
    org_3_an_invitation_is_open_only_before_its_expiry_time,
    org_3_an_invitation_is_open_only_with_an_active_inviter_and_organization,
    api_8_list_open_invitations_gives_the_pages_of_one_address,
    org_3_accept_invitation_writes_the_member_and_closes_the_invitation,
    org_3_accept_invitation_counts_a_new_owner,
    org_3_accept_invitation_refuses_a_user_without_the_verified_address,
    org_3_accept_invitation_refuses_an_inviter_with_different_roles,
    org_3_accept_invitation_refuses_an_invitation_that_is_not_open,
    org_3_accept_invitation_refuses_a_deleted_user_inviter_and_organization,
    org_3_accept_invitation_keeps_the_roles_of_a_member,
    org_3_two_acceptances_at_the_same_time_give_one_member,
    org_3_reject_invitation_changes_only_an_open_invitation_to_the_user,
    org_3_reject_invitation_refuses_an_inviter_and_an_organization_that_are_not_active,
    sto_9_delete_expired_invitations_deletes_each_state_in_batches,
    sto_14_the_purge_of_the_inviter_keeps_the_invitation_with_no_inviter,
    sto_19_the_purge_plan_of_an_organization_counts_the_invitations_and_their_roles,
    sto_19_the_purge_plan_of_a_user_has_no_invitation,
}

/// Makes a statement of a file of the SQLite store.
macro_rules! store_statement {
    ($path:literal $(, $value:expr)* $(,)?) => {
        Statement {
            sql: include_str!(concat!("../../../storage/sqlite/sql/organizations/", $path)),
            values: vec![$(Value::from($value)),*],
        }
    };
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
            let (organization, user) = (organization.to_string(), user.to_string());
            let mut list = List::default();
            list.write(store_statement!(
                "member_create.sql",
                organization.as_str(),
                user.as_str(),
                at.unix_micros()
            ));
            for role in roles {
                list.write(store_statement!(
                    "member_role_create.sql",
                    organization.as_str(),
                    user.as_str(),
                    *role
                ));
            }
            if roles.contains(&OWNER) {
                list.write(store_statement!("owner_count_increase.sql", organization));
            }
            assert_eq!(list.run(self.store(), |_| Ok(())).await, Ok(()));
        })
    }

    fn owner_count(&self, organization: OrganizationId) -> BoxFuture<'_, Option<u64>> {
        Box::pin(async move {
            let count = statement!("organization_owner_count.sql", organization.to_string());
            let count = self.value::<i64>(count, "owner_count").await?;
            u64::try_from(count).ok()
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
            let (organization, user) = (organization.to_string(), user.to_string());
            let source = statement!("member_source.sql", organization, user);
            self.value(source, "source").await
        })
    }
}

/// The start of the name of each operation of this module.
pub(crate) const PREFIX: &str = "organizations_";

const OWNER: &str = "owner";
const MEMBER: &str = "member";
const MANY: u32 = 100;

const DONE: &str = "Ok(Done)";
const STALE: &str = "Ok(Stale)";
const LAST_OWNER: &str = "Ok(LastOwner)";
/// The result of an invitation that replaced no invitation.
const NEW: &str = "Ok(Done { replaced: None })";

fn organization_id(n: u8) -> Check<OrganizationId> {
    OrganizationId::new(at(0)?, [100 + n; 10]).map_err(text)
}

fn invitation_id(n: u8) -> Check<InvitationId> {
    InvitationId::new(at(0)?, [n; 10]).map_err(text)
}

fn address(n: u8) -> String {
    format!("user{n}@example.com")
}

/// The user 1 creates the organization `n`.
async fn create(store: &D1Store, n: u8, slug: &str, max_owned: u32) -> Check<String> {
    let new = StoredOrganization {
        id: organization_id(n)?,
        name: format!("Organization {n}"),
        slug: slug.to_owned(),
        logo_url: None,
        created_at: at(0)?,
        updated_at: at(0)?,
    };
    let created = store.create_organization(&new, user_id(1)?, max_owned);
    Ok(text(created.await))
}

fn slug(n: u8) -> String {
    format!("organization-{n}")
}

/// Makes the tables, the user 1, and the organization 1 of the user 1.
async fn owned(context: &Context) -> Check<D1Store> {
    let store = given(context).await?;
    is(&create(&store, 1, &slug(1), MANY).await?, DONE)?;
    Ok(store)
}

/// Examines one result.
fn is(found: &str, expected: &str) -> Check {
    equal(&found, &expected)
}

/// Writes the user `n` with a verified address.
async fn verified(store: &D1Store, n: u8) -> Check<UserId> {
    let mut new = user(n, &address(n))?;
    new.email_verified_at = Some(at(0)?);
    equal(&store.create_user(&new, at(0)?).await, &Ok(()))?;
    Ok(new.id)
}

/// Writes the user `n`, who becomes a member of the organization 1 with the role `role`.
async fn joined(store: &D1Store, n: u8, role: &str) -> Check<UserId> {
    let user = verified(store, n).await?;
    is(&invite(store, n, &address(n), role, MANY).await?, NEW)?;
    is(&accept(store, n, user, role).await?, DONE)?;
    Ok(user)
}

/// The user 1 with the role owner writes the invitation `n` to the address `to`.
async fn invite(store: &D1Store, n: u8, to: &str, role: &str, max_open: u32) -> Check<String> {
    let new = NewInvitation {
        id: invitation_id(n)?,
        organization: organization_id(1)?,
        inviter: Authority {
            caller: user_id(1)?,
            roles: &[OWNER.to_owned()],
        },
        can_read_members: true,
        email: &Email::new(to),
        roles: &[role.to_owned()],
        token_digest: &digest(n),
        created_at: at(1)?,
        expires_at: at(1000)?,
        max_open,
    };
    Ok(text(store.create_invitation(&new).await))
}

/// Accepts the invitation `n` of the user 1, who has the role owner.
async fn accept(store: &D1Store, n: u8, user: UserId, role: &str) -> Check<String> {
    let acceptance = Acceptance {
        invitation: invitation_id(n)?,
        organization: organization_id(1)?,
        inviter: Authority {
            caller: user_id(1)?,
            roles: &[OWNER.to_owned()],
        },
        user,
        roles: &[role.to_owned()],
        now: at(2)?,
    };
    Ok(text(store.accept_invitation(&acceptance).await))
}

async fn cancel(store: &D1Store, n: u8) -> Check<String> {
    let authority = Authority {
        caller: user_id(1)?,
        roles: &[OWNER.to_owned()],
    };
    let canceled = store.cancel_invitation(organization_id(1)?, invitation_id(n)?, authority);
    Ok(text(canceled.await))
}

/// The owner `caller` changes the role `from` of the member `member` in the organization 1.
async fn change(
    store: &D1Store,
    caller: UserId,
    (member, from): (UserId, &str),
    to: Option<&str>,
) -> Check<String> {
    let to = to.map(|role| [role.to_owned()]);
    let update = MemberUpdate {
        organization: organization_id(1)?,
        authority: Authority {
            caller,
            roles: &[OWNER.to_owned()],
        },
        member,
        roles: &[from.to_owned()],
        new_roles: to.as_ref().map(<[String; 1]>::as_slice),
    };
    Ok(text(store.update_member(&update).await))
}

/// The user 1 with the role owner changes the organization `n`.
async fn rename(store: &D1Store, n: u8, name: &str, slug: Option<&str>) -> Check<String> {
    let authority = Authority {
        caller: user_id(1)?,
        roles: &[OWNER.to_owned()],
    };
    let changes = OrganizationChanges {
        name: Some(name.to_owned()),
        slug: slug.map(str::to_owned),
        logo_url: None,
    };
    let written = store.update_organization(organization_id(n)?, authority, &changes, at(2)?);
    Ok(text(written.await))
}

async fn delete(store: &D1Store, with_caller: bool) -> Check<String> {
    let roles = [OWNER.to_owned()];
    let caller = user_id(1)?;
    let authority = with_caller.then_some(Authority {
        caller,
        roles: &roles,
    });
    let deleted = store.delete_organization(organization_id(1)?, authority, at(2)?);
    Ok(text(deleted.await))
}

/// Runs the operation of the request `number`. Gives the number, then the result of each call.
pub(crate) async fn call(db: D1Database, operation: &str, number: &str) -> Check<String> {
    let store = D1Store::new(db);
    let number: u8 = number.parse().map_err(text)?;
    let (ada, bob, n) = (user_id(1)?, user_id(2)?, 10 + number);
    let even = number.is_multiple_of(2);
    let found = match operation.trim_start_matches(PREFIX) {
        "place" => vec![create(&store, number, &slug(number), 1).await?],
        "slug" => vec![create(&store, number, "shared", MANY).await?],
        // The first request deletes the user. Each other request creates an organization.
        "creator" if number == 0 => vec![text(store.delete_user(ada, at(1)?).await)],
        "creator" => vec![create(&store, number, &slug(number), MANY).await?],
        "rename" => vec![rename(&store, number, "New", Some("shared")).await?],
        // The two first results are the calls of the race. Each result after them must be stale.
        "caller" => vec![
            rename(&store, 1, &n.to_string(), None).await?,
            change(&store, bob, (ada, OWNER), Some(MEMBER)).await?,
            rename(&store, 1, "after", None).await?,
            change(&store, ada, (bob, OWNER), None).await?,
            delete(&store, true).await?,
            invite(&store, 20 + n, "new@example.com", MEMBER, MANY).await?,
            cancel(&store, n).await?,
            accept(&store, n, user_id(n)?, MEMBER).await?,
        ],
        "member" => {
            let to = format!("role{number}");
            vec![change(&store, ada, (bob, MEMBER), Some(&to)).await?]
        }
        "demote" => {
            let (caller, member) = if even { (ada, bob) } else { (bob, ada) };
            vec![change(&store, caller, (member, OWNER), Some(MEMBER)).await?]
        }
        // An owner leaves, loses the role, or is deleted.
        "go" => {
            let owner = user_id(1 + number)?;
            let to = number.is_multiple_of(3).then_some(MEMBER);
            vec![if number % 3 == 2 {
                text(store.delete_user(owner, at(1)?).await)
            } else {
                change(&store, owner, (owner, OWNER), to).await?
            }]
        }
        "delete" => vec![delete(&store, even).await?],
        "purge" => vec![text(
            store.purge_organization(organization_id(1)?, None).await,
        )],
        // The first request deletes the owner. Each other request restores the organization.
        "owner" if number == 0 => vec![text(store.delete_user(ada, at(3)?).await)],
        "owner" | "restore" => vec![text(store.restore_organization(organization_id(1)?).await)],
        "session" => {
            let (session, organization) = (session_id(1)?, organization_id(1)?);
            vec![
                text(store.set_session_organization(session, organization).await),
                change(&store, ada, (ada, OWNER), None).await?,
                text(store.set_session_organization(session, organization).await),
            ]
        }
        "invite" => vec![invite(&store, number, &address(n), MEMBER, 1).await?],
        "replace" => vec![invite(&store, number, "new@example.com", MEMBER, 1).await?],
        // The first request accepts an invitation. Each other request invites the same address.
        "accept" if number == 0 => vec![accept(&store, 100, bob, MEMBER).await?],
        "accept" => vec![invite(&store, number, &address(2), MEMBER, MANY).await?],
        "answer" => vec![match number % 3 {
            0 => accept(&store, 2, bob, OWNER).await?,
            1 => cancel(&store, 2).await?,
            _ => {
                let rejected = store.reject_invitation(invitation_id(2)?, bob, at(2)?);
                let answer = |won| {
                    if won {
                        Answered::Done
                    } else {
                        Answered::Closed
                    }
                };
                text(rejected.await.map(answer))
            }
        }],
        "join" => vec![accept(&store, 2, bob, OWNER).await?],
        _ => return Err(format!("no operation {operation}")),
    };
    Ok(format!("{number}|{}", found.join("|")))
}

/// Runs the requests at the same time. Gives the results of the call `index` of each request, in
/// the sequence of the numbers, in the list `index`.
async fn race(context: &Context, operation: &str) -> Check<Vec<Vec<String>>> {
    // The sequence of the rows is the sequence of the numbers, because each number is one digit.
    let rows = race_of(context, &format!("{PREFIX}{operation}"), REQUESTS).await?;
    let mut columns = Vec::new();
    for row in rows {
        for (index, result) in row.split('|').skip(1).enumerate() {
            if columns.len() == index {
                columns.push(Vec::new());
            }
            let column: Option<&mut Vec<String>> = columns.get_mut(index);
            column.ok_or("no column")?.push(result.to_owned());
        }
    }
    Ok(columns)
}

/// Runs the requests with one call at the same time.
async fn race_one(context: &Context, operation: &str) -> Check<Vec<String>> {
    let columns = race(context, operation).await?;
    let [column] = <[_; 1]>::try_from(columns).map_err(text)?;
    Ok(column)
}

/// Gives the numbers of the requests with the result `expected`.
fn numbers(found: &[String], expected: &str) -> Vec<u8> {
    let numbers = (0..).zip(found).filter(|(_, result)| *result == expected);
    numbers.map(|(number, _)| number).collect()
}

/// Gives the number of the one request with the result `won`. Each other request must have the
/// result `lost`.
fn winner(found: &[String], won: &str, lost: &str) -> Check<u8> {
    let mut sorted = found.to_vec();
    sorted.sort();
    equal(&sorted, &one_of(won, lost))?;
    numbers(found, won).pop().ok_or_else(|| text(found))
}

/// Gives the identifiers of the pending invitations of the organization 1.
async fn pending(store: &D1Store) -> Check<Vec<InvitationId>> {
    with_status(store, InvitationStatus::Pending).await
}

/// Gives the identifiers of the invitations of the organization 1 with the status `status`.
async fn with_status(store: &D1Store, status: InvitationStatus) -> Check<Vec<InvitationId>> {
    let listed = store
        .list_invitations(organization_id(1)?, None, MANY)
        .await;
    let listed = listed.map_err(text)?.into_iter();
    let listed = listed.filter(|row| row.status == status);
    Ok(listed.map(|row| row.id).collect())
}

/// The result of an invitation that replaced the invitation `id`.
fn replaced(id: InvitationId) -> String {
    text(Ok::<_, StoreError>(Invited::Done { replaced: Some(id) }))
}

/// Goes from the invitation `last` back through the replaced invitations. Each call has the number
/// of its invitation and its result. Gives an error if no chain contains each call one time and
/// ends with a call that replaced no invitation.
fn one_chain(last: InvitationId, calls: &[(u8, String)]) -> Check {
    // The key is the result of a call that replaced the invitation.
    let mut open = BTreeMap::new();
    for (n, result) in calls {
        open.insert(replaced(invitation_id(*n)?), result.clone());
    }
    let mut next = replaced(last);
    while let Some(result) = open.remove(&next) {
        next = result;
    }
    if next == NEW && open.is_empty() {
        return Ok(());
    }
    Err(format!("no chain from {last:?}: {calls:?}"))
}

/// Gives the roles of a member of the organization 1.
async fn roles(store: &D1Store, user: UserId) -> Check<Vec<String>> {
    let member = store.find_member(organization_id(1)?, user).await;
    Ok(member.map_err(text)?.ok_or("no member")?.roles)
}

/// Gives the name and the slug of each organization of the user 1.
async fn listed(store: &D1Store) -> Check<Vec<(String, String)>> {
    let listed = store.list_organizations(user_id(1)?, None, MANY).await;
    let listed = listed
        .map_err(text)?
        .into_iter()
        .map(|row| row.organization);
    Ok(listed.map(|row| (row.name, row.slug)).collect())
}

/// Only a different program can write such a row (STO-3). The page must not hide it.
pub(crate) async fn sto_3_the_first_page_of_the_members_gives_an_error_for_the_smallest_time(
    context: Context,
) -> Check {
    let store = owned(&context).await?;
    let bob = verified(&store, 2).await?.to_string();
    let organization = organization_id(1)?;
    // D1 accepts no such parameter (STO-4). Thus the time is in the SQL.
    let sql = "INSERT INTO pqauth_memberships (organization_id, user_id, source, created_at)
        VALUES (?, ?, 'manual', -9223372036854775808)";
    let values = [(&organization.to_string()).into(), (&bob).into()];
    query(&context.db, sql, values).await?;
    let listed = store.list_members(organization, None, MANY).await;
    equal(&listed, &Err(StoreError::InvalidRow))
}

pub(crate) async fn org_4_one_of_the_creations_at_the_same_time_gets_the_last_place_of_the_user(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    let found = race_one(&context, "place").await?;
    let winner = winner(&found, DONE, "Ok(MaximumOwned)")?;
    let expected = (format!("Organization {winner}"), slug(winner));
    equal(&listed(&store).await?, &vec![expected])
}

pub(crate) async fn org_4_one_of_the_creations_with_one_slug_at_the_same_time_is_written(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    let found = race_one(&context, "slug").await?;
    let winner = winner(&found, DONE, "Ok(SlugTaken)")?;
    // No principal of a refused creation stays. Thus the same identifiers are free.
    for number in (0..8).filter(|number| *number != winner) {
        is(&create(&store, number, &slug(number), MANY).await?, DONE)?;
    }
    Ok(())
}

pub(crate) async fn org_4_a_deleted_user_has_no_organization_of_a_creation_at_the_same_time(
    context: Context,
) -> Check {
    given(&context).await?;
    let mut found = race_one(&context, "creator").await?;
    let deleted = found.remove(0);
    // The deletion is the first call, or it is after an organization with its last owner.
    let expected = if deleted == "Ok(true)" {
        "Err(Deleted)"
    } else {
        is(&deleted, "Err(LastOwner)")?;
        DONE
    };
    equal(&found, &vec![expected.to_owned(); 7])
}

pub(crate) async fn org_4_one_of_the_changes_to_one_slug_at_the_same_time_is_written(
    context: Context,
) -> Check {
    let store = given(&context).await?;
    for number in 0..8 {
        is(&create(&store, number, &slug(number), MANY).await?, DONE)?;
    }
    let found = race_one(&context, "rename").await?;
    let winner = winner(&found, DONE, "Ok(SlugTaken)")?;
    let expected = (0..8).map(|number| {
        if number == winner {
            ("New".to_owned(), "shared".to_owned())
        } else {
            (format!("Organization {number}"), slug(number))
        }
    });
    equal(&listed(&store).await?, &expected.collect())
}

pub(crate) async fn org_4_no_change_is_written_after_the_caller_lost_the_role_at_the_same_time(
    context: Context,
) -> Check {
    let store = owned(&context).await?;
    let bob = joined(&store, 2, OWNER).await?;
    for n in 10..18 {
        verified(&store, n).await?;
        is(&invite(&store, n, &address(n), MEMBER, MANY).await?, NEW)?;
    }
    let found = race(&context, "caller").await?;
    let [before, demoted, after @ ..] = found.as_slice() else {
        return Err(text(found));
    };
    equal(&after.concat(), &vec![STALE.to_owned(); 48])?;
    let winner = winner(demoted, DONE, STALE)?;
    let renamed = numbers(before, DONE);
    equal(&(renamed.len() + numbers(before, STALE).len()), &8)?;
    equal(&renamed.contains(&winner), &true)?;
    let organization = organization_id(1)?;
    let name = store.find_membership(organization, bob).await;
    let name = name.map_err(text)?.ok_or("no member")?.organization.name;
    let written = renamed.iter().any(|n| (10 + n).to_string() == name);
    equal(&written, &true)?;
    // Each invitation is open, and no person became a member.
    equal(&store.count_members(organization).await, &Ok(2))?;
    equal(&pending(&store).await?.len(), &8)
}

pub(crate) async fn org_4_one_of_the_changes_of_one_member_at_the_same_time_is_written(
    context: Context,
) -> Check {
    let store = owned(&context).await?;
    let bob = joined(&store, 2, MEMBER).await?;
    let winner = winner(&race_one(&context, "member").await?, DONE, STALE)?;
    equal(&roles(&store, bob).await?, &vec![format!("role{winner}")])
}

pub(crate) async fn org_4_one_of_the_demotions_of_two_owners_at_the_same_time_is_written(
    context: Context,
) -> Check {
    let store = owned(&context).await?;
    let (ada, bob) = (user_id(1)?, joined(&store, 2, OWNER).await?);
    let winner = winner(&race_one(&context, "demote").await?, DONE, STALE)?;
    let (owner, member) = if winner.is_multiple_of(2) {
        (ada, bob)
    } else {
        (bob, ada)
    };
    equal(&roles(&store, owner).await?, &vec![OWNER.to_owned()])?;
    equal(&roles(&store, member).await?, &vec![MEMBER.to_owned()])
}

pub(crate) async fn org_4_the_last_owner_stays_when_all_the_owners_go_at_the_same_time(
    context: Context,
) -> Check {
    let store = owned(&context).await?;
    for n in 2..=8 {
        joined(&store, n, OWNER).await?;
    }
    let found = race_one(&context, "go").await?;
    // The deletion of a user has its own results.
    let same = (0..).zip(found).map(|(number, result)| match &*result {
        "Ok(true)" if number % 3 == 2 => DONE.to_owned(),
        "Err(LastOwner)" if number % 3 == 2 => LAST_OWNER.to_owned(),
        _ => result,
    });
    let last = user_id(1 + winner(&same.collect::<Vec<_>>(), LAST_OWNER, DONE)?)?;
    let owners = store.list_owners(organization_id(1)?).await;
    let owners: Vec<_> = owners.map_err(text)?.iter().map(|owner| owner.id).collect();
    equal(&owners, &vec![last])?;
    // The count is also one.
    is(
        &change(&store, last, (last, OWNER), None).await?,
        LAST_OWNER,
    )
}

pub(crate) async fn sto_19_one_of_the_deletions_of_an_organization_at_the_same_time_marks_it(
    context: Context,
) -> Check {
    let store = owned(&context).await?;
    winner(&race_one(&context, "delete").await?, DONE, STALE)?;
    let active = store.organization_is_active(organization_id(1)?).await;
    equal(&active, &Ok(false))
}

pub(crate) async fn sto_19_one_of_the_restores_and_one_of_the_purges_at_the_same_time_wins(
    context: Context,
) -> Check {
    let store = owned(&context).await?;
    for operation in ["restore", "purge"] {
        is(&delete(&store, false).await?, DONE)?;
        winner(
            &race_one(&context, operation).await?,
            "Ok(true)",
            "Ok(false)",
        )?;
    }
    equal(&store.slug_exists(&slug(1)).await, &Ok(false))
}

pub(crate) async fn org_4_no_organization_comes_back_without_its_owner_who_is_deleted_at_the_same_time(
    context: Context,
) -> Check {
    let store = owned(&context).await?;
    is(&delete(&store, false).await?, DONE)?;
    let mut found = race_one(&context, "owner").await?;
    let deleted = found.remove(0);
    let active = store.organization_is_active(organization_id(1)?).await;
    if deleted == "Ok(true)" {
        equal(&found, &vec!["Err(LastOwner)".to_owned(); 7])?;
        return equal(&active, &Ok(false));
    }
    is(&deleted, "Err(LastOwner)")?;
    equal(&numbers(&found, "Ok(true)").len(), &1)?;
    equal(&numbers(&found, "Ok(false)").len(), &6)?;
    equal(&active, &Ok(true))
}

pub(crate) async fn org_2_no_session_gets_an_organization_after_its_user_left_at_the_same_time(
    context: Context,
) -> Check {
    let store = owned(&context).await?;
    joined(&store, 2, OWNER).await?;
    equal(&store.create_session(&session(1)?).await, &Ok(()))?;
    let found = race(&context, "session").await?;
    let [before, left, after] = found.as_slice() else {
        return Err(text(found));
    };
    let winner = winner(left, DONE, STALE)?;
    let won = numbers(before, "Ok(true)");
    equal(&won.contains(&winner), &true)?;
    equal(&(won.len() + numbers(before, "Ok(false)").len()), &8)?;
    equal(after, &vec!["Ok(false)".to_owned(); 8])?;
    let preferred = store.find_session_organization(session_id(1)?).await;
    equal(&preferred, &Ok(None))
}

pub(crate) async fn org_3_one_of_the_invitations_at_the_same_time_gets_the_last_place(
    context: Context,
) -> Check {
    let store = owned(&context).await?;
    let found = race_one(&context, "invite").await?;
    let winner = winner(&found, NEW, "Ok(MaximumOpen)")?;
    equal(&pending(&store).await?, &vec![invitation_id(winner)?])
}

pub(crate) async fn org_3_the_chain_of_the_replaced_invitations_contains_each_call_one_time(
    _: Context,
) -> Check {
    let chain = |last: u8, calls: &[(u8, Option<u8>)]| {
        let mut results = Vec::new();
        for (n, id) in calls {
            let result = id.map(|id| invitation_id(id).map(replaced)).transpose()?;
            results.push((*n, result.unwrap_or_else(|| NEW.to_owned())));
        }
        Ok::<_, String>(one_chain(invitation_id(last)?, &results).is_ok())
    };
    equal(&chain(1, &[(0, Some(2)), (1, Some(0)), (2, None)])?, &true)?;
    // Each call after the first one returned its own identifier.
    let own: Vec<_> = (0..8).map(|n| (n, (n > 0).then_some(n))).collect();
    equal(&chain(0, &own)?, &false)?;
    // The calls 1 and 2 replaced each other.
    equal(&chain(0, &[(0, None), (1, Some(2)), (2, Some(1))])?, &false)?;
    // The chain does not end, or it ends with an invitation of no call.
    equal(&chain(0, &[(0, Some(1)), (1, Some(0))])?, &false)?;
    equal(&chain(0, &[(0, Some(1)), (1, Some(9))])?, &false)?;
    // The chain starts at an invitation that a call replaced.
    equal(&chain(0, &[(0, None), (1, Some(0))])?, &false)
}

pub(crate) async fn org_3_each_invitation_to_one_address_at_the_same_time_replaces_a_different_one(
    context: Context,
) -> Check {
    let store = owned(&context).await?;
    // The maximum is one. Thus a replaced invitation does not count.
    let found = race_one(&context, "replace").await?;
    let pending = pending(&store).await?;
    let [last] = pending[..] else {
        return Err(text(pending));
    };
    // A later request replaced each invitation, or the invitation is the pending one.
    one_chain(last, &(0..).zip(found).collect::<Vec<_>>())
}

pub(crate) async fn org_3_no_invitation_to_a_member_stays_open_after_an_acceptance_at_the_same_time(
    context: Context,
) -> Check {
    let store = owned(&context).await?;
    verified(&store, 2).await?;
    let first = invite(&store, 100, &address(2), MEMBER, MANY).await?;
    is(&first, NEW)?;
    let mut calls = vec![(100, first)];
    let mut found = race_one(&context, "accept").await?;
    let accepted = found.remove(0);
    let pending = pending(&store).await?;
    // The acceptance is the first call, or a new invitation replaced the invitation.
    if accepted == DONE {
        equal(&found, &vec!["Ok(AlreadyMember)".to_owned(); 7])?;
        equal(&pending, &vec![])?;
        // The chain has only the invitation that the person accepted.
        let accepted = with_status(&store, InvitationStatus::Accepted).await?;
        let [last] = accepted[..] else {
            return Err(text(accepted));
        };
        return one_chain(last, &calls);
    }
    is(&accepted, "Ok(Closed)")?;
    let done = |result: &String| result.starts_with("Ok(Done { replaced: Some(");
    equal(&found.iter().all(done), &true)?;
    let [last] = pending[..] else {
        return Err(text(pending));
    };
    // The chain goes from the pending invitation back to the first one.
    calls.extend((1..).zip(found));
    one_chain(last, &calls)?;
    equal(&store.count_members(organization_id(1)?).await, &Ok(1))
}

pub(crate) async fn org_3_one_of_the_answers_to_an_invitation_at_the_same_time_wins(
    context: Context,
) -> Check {
    let store = owned(&context).await?;
    verified(&store, 2).await?;
    is(&invite(&store, 2, &address(2), OWNER, MANY).await?, NEW)?;
    let found = race_one(&context, "answer").await?;
    let (status, owners, leave) = match winner(&found, DONE, "Ok(Closed)")? % 3 {
        0 => (InvitationStatus::Accepted, 2, DONE),
        1 => (InvitationStatus::Canceled, 1, LAST_OWNER),
        _ => (InvitationStatus::Rejected, 1, LAST_OWNER),
    };
    let organization = organization_id(1)?;
    let found = store.find_invitation(organization, invitation_id(2)?).await;
    equal(
        &found.map(|row| row.map(|row| row.status)),
        &Ok(Some(status)),
    )?;
    let found = store.list_owners(organization).await;
    equal(&found.map(|owners| owners.len()), &Ok(owners))?;
    // The count of the owners agrees with the result.
    let ada = user_id(1)?;
    is(&change(&store, ada, (ada, OWNER), None).await?, leave)
}

pub(crate) async fn org_3_one_of_the_acceptances_at_the_same_time_gives_one_owner(
    context: Context,
) -> Check {
    let store = owned(&context).await?;
    let bob = verified(&store, 2).await?;
    is(&invite(&store, 2, &address(2), OWNER, MANY).await?, NEW)?;
    winner(&race_one(&context, "join").await?, DONE, "Ok(Closed)")?;
    let members = store.count_members(organization_id(1)?).await;
    equal(&members, &Ok(2))?;
    // The count increased one time: one owner can leave, but not the second one.
    for (user, written) in [(bob, DONE), (user_id(1)?, LAST_OWNER)] {
        is(&change(&store, user, (user, OWNER), None).await?, written)?;
    }
    Ok(())
}

/// An identifier with the length of an identifier that is not one. pqauth does not write it.
const NOT_AN_ID: &str = "zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz";

/// STO-3: the identifier of the replaced invitation is not readable. The batch cancels it, writes
/// the new invitation, and gives the error of the row with the result.
pub(crate) async fn sto_3_create_invitation_committed_gives_the_new_invitation_and_the_error_of_the_row(
    context: Context,
) -> Check {
    let store = owned(&context).await?;
    let sql = include_str!("../../../storage/sqlite/sql/organizations/invitation_create.sql");
    let values = [
        Parameter::Text(NOT_AN_ID.to_owned()),
        Parameter::Text(organization_id(1)?.to_string()),
        Parameter::Text(address(2)),
        Parameter::Text(user_id(1)?.to_string()),
        Parameter::Blob(digest(9).as_bytes().to_vec()),
        Parameter::Integer(at(1)?.unix_micros()),
        Parameter::Integer(at(1000)?.unix_micros()),
    ];
    query(&context.db, sql, values).await?;
    let new = NewInvitation {
        id: invitation_id(2)?,
        organization: organization_id(1)?,
        inviter: Authority {
            caller: user_id(1)?,
            roles: &[OWNER.to_owned()],
        },
        can_read_members: true,
        email: &Email::new(address(2)),
        roles: &[MEMBER.to_owned()],
        token_digest: &digest(2),
        created_at: at(1)?,
        expires_at: at(1000)?,
        max_open: MANY,
    };
    let created = store.create_invitation_committed(&new).await;
    let done = Invited::Done { replaced: None };
    let expected = (done, Err(StoreError::InvalidRow));
    equal(&created.map(Committed::into_parts), &Ok(expected))?;
    let found = store.find_invitation(organization_id(1)?, invitation_id(2)?);
    let status = found.await.map(|found| found.map(|found| found.status));
    equal(&status, &Ok(Some(InvitationStatus::Pending)))?;
    // The batch canceled the corrupt invitation. Thus a new invitation replaces nothing.
    let again = NewInvitation {
        id: invitation_id(3)?,
        token_digest: &digest(3),
        ..new
    };
    let created = store.create_invitation_committed(&again).await;
    let replaced = Invited::Done {
        replaced: Some(invitation_id(2)?),
    };
    equal(&created.map(Committed::into_parts), &Ok((replaced, Ok(()))))
}
