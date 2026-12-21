//! Calls of `OrganizationStore` and `InvitationStore` at the same time, on a database file with
//! more than one connection (ORG-2, ORG-3, ORG-4, STO-3). The tests on D1 in
//! `crates/tools/worker-tests/src/organizations.rs` give the same results.

use core::fmt::Debug;
use std::collections::BTreeMap;

use pqauth_core::session::SessionStore as _;
use pqauth_core::store::{Committed, StoreError};
use pqauth_core::user::UserStore as _;
use pqauth_organizations::store::{
    Acceptance, Answered, Authority, Created, InvitationStatus, InvitationStore as _, Invited,
    MemberUpdate, NewInvitation, OrganizationChanges, OrganizationStore as _, StoredOrganization,
    Written,
};
use pqauth_store_sqlite::SqliteStore;
use pqauth_types::{Email, InvitationId, OrganizationId, UserId};

use crate::races::{CALLS, at, digest, given, race, session, user, user_id};
use crate::support::{memory_pool, run};

const OWNER: &str = "owner";
const MEMBER: &str = "member";
const MANY: u32 = 100;

fn organization_id(n: u8) -> OrganizationId {
    OrganizationId::new(at(0), [100 + n; 10]).unwrap()
}

fn organization(n: u8, slug: &str) -> StoredOrganization {
    StoredOrganization {
        id: organization_id(n),
        name: format!("Organization {n}"),
        slug: slug.to_owned(),
        logo_url: None,
        created_at: at(0),
        updated_at: at(0),
    }
}

fn invitation_id(n: u8) -> InvitationId {
    InvitationId::new(at(0), [n; 10]).unwrap()
}

/// Writes the organization `n` of the user 1.
async fn owned(store: &SqliteStore, n: u8) -> OrganizationId {
    let new = organization(n, &format!("organization-{n}"));
    let created = store.create_organization(&new, user_id(1), MANY).await;
    assert_eq!(created, Ok(Created::Done));
    new.id
}

fn address(n: u8) -> String {
    format!("user{n}@example.com")
}

/// Writes the user `n` with a verified address.
async fn verified(store: &SqliteStore, n: u8) -> UserId {
    let mut new = user(n, &address(n));
    new.email_verified_at = Some(at(0));
    store.create_user(&new, at(0)).await.unwrap();
    new.id
}

/// Writes the user `n`, who becomes a member of the organization 1 with the role `role`.
async fn joined(store: &SqliteStore, n: u8, role: &str) -> UserId {
    let user = verified(store, n).await;
    let invited = invite(store, n, &address(n), role, MANY).await;
    assert_eq!(invited, Ok(Invited::Done { replaced: None }));
    assert_eq!(accept(store, n, user, role).await, Ok(Answered::Done));
    user
}

/// The user 1 with the role owner writes the invitation `n` to the address `to`.
async fn invite(
    store: &SqliteStore,
    n: u8,
    to: &str,
    role: &str,
    max_open: u32,
) -> Result<Invited, StoreError> {
    let new = NewInvitation {
        id: invitation_id(n),
        organization: organization_id(1),
        inviter: Authority {
            caller: user_id(1),
            roles: &[OWNER.to_owned()],
        },
        can_read_members: true,
        email: &Email::new(to),
        roles: &[role.to_owned()],
        token_digest: &digest(n),
        created_at: at(1),
        expires_at: at(1000),
        max_open,
    };
    store.create_invitation(&new).await
}

/// Accepts the invitation `n` of the user 1, who has the role owner.
async fn accept(
    store: &SqliteStore,
    n: u8,
    user: UserId,
    role: &str,
) -> Result<Answered, StoreError> {
    let acceptance = Acceptance {
        invitation: invitation_id(n),
        organization: organization_id(1),
        inviter: Authority {
            caller: user_id(1),
            roles: &[OWNER.to_owned()],
        },
        user,
        roles: &[role.to_owned()],
        now: at(2),
    };
    store.accept_invitation(&acceptance).await
}

async fn cancel(store: &SqliteStore, n: u8) -> Result<Answered, StoreError> {
    let authority = Authority {
        caller: user_id(1),
        roles: &[OWNER.to_owned()],
    };
    store
        .cancel_invitation(organization_id(1), invitation_id(n), authority)
        .await
}

/// The owner `caller` changes the role `from` of the member `member` in the organization 1.
async fn change(
    store: &SqliteStore,
    caller: UserId,
    (member, from): (UserId, &str),
    to: Option<&str>,
) -> Result<Written, StoreError> {
    let to = to.map(|role| [role.to_owned()]);
    let update = MemberUpdate {
        organization: organization_id(1),
        authority: Authority {
            caller,
            roles: &[OWNER.to_owned()],
        },
        member,
        roles: &[from.to_owned()],
        new_roles: to.as_ref().map(<[String; 1]>::as_slice),
    };
    store.update_member(&update).await
}

/// The user 1 with the role owner changes the organization `n`.
async fn rename(
    store: &SqliteStore,
    n: u8,
    name: &str,
    slug: Option<&str>,
) -> Result<Written, StoreError> {
    let authority = Authority {
        caller: user_id(1),
        roles: &[OWNER.to_owned()],
    };
    let changes = OrganizationChanges {
        name: Some(name.to_owned()),
        slug: slug.map(str::to_owned),
        logo_url: None,
    };
    store
        .update_organization(organization_id(n), authority, &changes, at(2))
        .await
}

async fn delete(store: &SqliteStore, with_caller: bool) -> Result<Written, StoreError> {
    let roles = [OWNER.to_owned()];
    let authority = with_caller.then_some(Authority {
        caller: user_id(1),
        roles: &roles,
    });
    store
        .delete_organization(organization_id(1), authority, at(2))
        .await
}

/// Gives the role of a member of the organization 1.
async fn role(store: &SqliteStore, user: UserId) -> Vec<String> {
    let member = store.find_member(organization_id(1), user).await;
    member.unwrap().unwrap().roles
}

/// Gives the numbers of the calls with the result `expected`.
fn numbers<T: PartialEq>(found: &[T], expected: &T) -> Vec<u8> {
    (0..CALLS)
        .filter(|number| found[usize::from(*number)] == *expected)
        .collect()
}

/// Gives the number of the one call with the result `won`. Each other call must have the result
/// `lost`.
fn winner<T: PartialEq + Debug>(found: &[T], won: &T, lost: &T) -> u8 {
    assert_eq!(numbers(found, lost).len(), 7, "{found:?}");
    let [winner] = numbers(found, won)[..] else {
        panic!("{found:?}");
    };
    winner
}

#[test]
fn org_4_one_of_the_creations_at_the_same_time_gets_the_last_place_of_the_user() {
    given("org-places", |store| async move {
        let found = race(&store, |store, number| async move {
            let new = organization(number, &format!("organization-{number}"));
            store.create_organization(&new, user_id(1), 1).await
        })
        .await;
        let winner = winner(&found, &Ok(Created::Done), &Ok(Created::MaximumOwned));
        let listed = store.list_organizations(user_id(1), None, MANY).await;
        let ids = listed.unwrap().into_iter().map(|row| row.organization.id);
        assert!(ids.eq([organization_id(winner)]));
    });
}

#[test]
fn org_4_one_of_the_creations_with_one_slug_at_the_same_time_is_written() {
    given("org-slugs", |store| async move {
        let found = race(&store, |store, number| async move {
            let new = organization(number, "shared");
            store.create_organization(&new, user_id(1), MANY).await
        })
        .await;
        let winner = winner(&found, &Ok(Created::Done), &Ok(Created::SlugTaken));
        // No principal of a refused creation stays. Thus the same identifiers are free.
        for number in (0..CALLS).filter(|number| *number != winner) {
            owned(&store, number).await;
        }
    });
}

#[test]
fn org_4_a_deleted_user_has_no_organization_of_a_creation_at_the_same_time() {
    given("org-creator", |store| async move {
        let mut found = race(&store, |store, number| async move {
            if number == 0 {
                return format!("{:?}", store.delete_user(user_id(1), at(1)).await);
            }
            let new = organization(number, &format!("organization-{number}"));
            let created = store.create_organization(&new, user_id(1), MANY).await;
            format!("{created:?}")
        })
        .await;
        let deleted = found.remove(0);
        // The deletion is the first call, or it is after an organization with its last owner.
        let expected = if deleted == "Ok(true)" {
            "Err(Deleted)"
        } else {
            assert_eq!(deleted, "Err(LastOwner)");
            "Ok(Done)"
        };
        assert_eq!(found, [expected; 7]);
    });
}

#[test]
fn org_4_one_of_the_changes_to_one_slug_at_the_same_time_is_written() {
    given("org-renames", |store| async move {
        for number in 0..CALLS {
            owned(&store, number).await;
        }
        let found = race(&store, |store, number| async move {
            rename(&store, number, "New", Some("shared")).await
        })
        .await;
        let winner = winner(&found, &Ok(Written::Done), &Ok(Written::SlugTaken));
        let listed = store.list_organizations(user_id(1), None, MANY).await;
        let listed = listed.unwrap().into_iter();
        let listed = listed.map(|row| (row.organization.name, row.organization.slug));
        let expected = (0..CALLS).map(|number| {
            if number == winner {
                ("New".to_owned(), "shared".to_owned())
            } else {
                let old = organization(number, &format!("organization-{number}"));
                (old.name, old.slug)
            }
        });
        assert!(listed.eq(expected));
    });
}

/// Each call changes the name, removes the role of the caller, and then does each other change
/// of the same caller.
#[test]
fn org_4_no_change_is_written_after_the_caller_lost_the_role_at_the_same_time() {
    given("org-caller", |store| async move {
        let ada = user_id(1);
        let organization = owned(&store, 1).await;
        let bob = joined(&store, 2, OWNER).await;
        for n in 10..10 + CALLS {
            verified(&store, n).await;
            let invited = invite(&store, n, &address(n), MEMBER, MANY).await;
            assert_eq!(invited, Ok(Invited::Done { replaced: None }));
        }
        let found = race(&store, move |store, number| async move {
            let n = 10 + number;
            let before = rename(&store, 1, &n.to_string(), None).await;
            let demoted = change(&store, bob, (ada, OWNER), Some(MEMBER)).await;
            let written = [
                rename(&store, 1, "after", None).await,
                change(&store, ada, (bob, OWNER), None).await,
                delete(&store, true).await,
            ];
            assert_eq!(written, [Ok(Written::Stale); 3]);
            let new = invite(&store, 20 + n, "new@example.com", MEMBER, MANY).await;
            assert_eq!(new, Ok(Invited::Stale));
            let answered = [
                cancel(&store, n).await,
                accept(&store, n, user_id(n), MEMBER).await,
            ];
            assert_eq!(answered, [Ok(Answered::Stale); 2]);
            (before, demoted)
        })
        .await;
        let (before, demoted): (Vec<_>, Vec<_>) = found.into_iter().unzip();
        let winner = winner(&demoted, &Ok(Written::Done), &Ok(Written::Stale));
        let renamed = numbers(&before, &Ok(Written::Done));
        let stale = numbers(&before, &Ok(Written::Stale));
        assert_eq!(renamed.len() + stale.len(), 8, "{before:?}");
        assert!(renamed.contains(&winner), "{before:?}");
        let name = store.find_membership(organization, bob).await;
        let name = name.unwrap().unwrap().organization.name;
        assert!(renamed.iter().any(|n| (10 + n).to_string() == name));
        // Each invitation is open, and no person became a member.
        assert_eq!(store.count_members(organization).await, Ok(2));
        let listed = store.list_invitations(organization, None, MANY).await;
        let pending = listed.unwrap().into_iter();
        let pending = pending.filter(|row| row.status == InvitationStatus::Pending);
        assert_eq!(pending.count(), 8);
    });
}

#[test]
fn org_4_one_of_the_changes_of_one_member_at_the_same_time_is_written() {
    given("org-member", |store| async move {
        owned(&store, 1).await;
        let bob = joined(&store, 2, MEMBER).await;
        let found = race(&store, move |store, number| async move {
            let to = format!("role{number}");
            change(&store, user_id(1), (bob, MEMBER), Some(&to)).await
        })
        .await;
        let winner = winner(&found, &Ok(Written::Done), &Ok(Written::Stale));
        assert_eq!(role(&store, bob).await, [format!("role{winner}")]);
    });
}

#[test]
fn org_4_one_of_the_demotions_of_two_owners_at_the_same_time_is_written() {
    given("org-demotions", |store| async move {
        owned(&store, 1).await;
        let users = [user_id(1), joined(&store, 2, OWNER).await];
        let found = race(&store, move |store, number| async move {
            let caller = usize::from(number % 2);
            let member = (users[1 - caller], OWNER);
            change(&store, users[caller], member, Some(MEMBER)).await
        })
        .await;
        let winner = usize::from(winner(&found, &Ok(Written::Done), &Ok(Written::Stale)) % 2);
        assert_eq!(role(&store, users[winner]).await, [OWNER]);
        assert_eq!(role(&store, users[1 - winner]).await, [MEMBER]);
    });
}

#[test]
fn org_4_the_last_owner_stays_when_all_the_owners_go_at_the_same_time() {
    given("org-owners", |store| async move {
        let organization = owned(&store, 1).await;
        for n in 2..=CALLS {
            joined(&store, n, OWNER).await;
        }
        let found = race(&store, |store, number| async move {
            let user = user_id(1 + number);
            // An owner leaves, loses the role, or is deleted.
            if number % 3 == 2 {
                let deleted = store.delete_user(user, at(1)).await;
                assert!(matches!(deleted, Ok(true) | Err(StoreError::LastOwner)));
                return deleted == Ok(true);
            }
            let to = (number % 3 == 1).then_some(MEMBER);
            let written = change(&store, user, (user, OWNER), to).await;
            assert!(matches!(written, Ok(Written::Done | Written::LastOwner)));
            written == Ok(Written::Done)
        })
        .await;
        let last = user_id(1 + winner(&found, &false, &true));
        let owners = store.list_owners(organization).await.unwrap();
        assert!(owners.iter().map(|owner| owner.id).eq([last]));
        // The count is also one.
        let leave = change(&store, last, (last, OWNER), None).await;
        assert_eq!(leave, Ok(Written::LastOwner));
    });
}

#[test]
fn sto_19_one_of_the_deletions_of_an_organization_at_the_same_time_marks_it() {
    given("org-deletions", |store| async move {
        let organization = owned(&store, 1).await;
        let found = race(&store, |store, number| async move {
            delete(&store, number.is_multiple_of(2)).await
        })
        .await;
        winner(&found, &Ok(Written::Done), &Ok(Written::Stale));
        let active = store.organization_is_active(organization).await;
        assert_eq!(active, Ok(false));
    });
}

#[test]
fn sto_19_one_of_the_restores_and_one_of_the_purges_at_the_same_time_wins() {
    given("org-restores", |store| async move {
        let organization = owned(&store, 1).await;
        assert_eq!(delete(&store, false).await, Ok(Written::Done));
        let restored = race(&store, move |store, _| async move {
            store.restore_organization(organization).await
        })
        .await;
        winner(&restored, &Ok(true), &Ok(false));
        assert_eq!(delete(&store, false).await, Ok(Written::Done));
        let purged = race(&store, move |store, _| async move {
            store.purge_organization(organization, None).await
        })
        .await;
        winner(&purged, &Ok(true), &Ok(false));
        assert_eq!(store.slug_exists("organization-1").await, Ok(false));
    });
}

#[test]
fn org_4_no_organization_comes_back_without_its_owner_who_is_deleted_at_the_same_time() {
    given("org-restore-owner", |store| async move {
        let organization = owned(&store, 1).await;
        assert_eq!(delete(&store, false).await, Ok(Written::Done));
        let mut found = race(&store, move |store, number| async move {
            if number == 0 {
                return store.delete_user(user_id(1), at(3)).await;
            }
            store.restore_organization(organization).await
        })
        .await;
        let last = Err(StoreError::LastOwner);
        let deleted = found.remove(0);
        let active = store.organization_is_active(organization).await;
        if deleted == Ok(true) {
            assert_eq!(found, [last; 7]);
            assert_eq!(active, Ok(false));
        } else {
            assert_eq!(deleted, last);
            found.sort_by_key(|result| *result != Ok(true));
            let no = Ok(false);
            assert_eq!(found, [Ok(true), no, no, no, no, no, no]);
            assert_eq!(active, Ok(true));
        }
    });
}

#[test]
fn org_2_no_session_gets_an_organization_after_its_user_left_at_the_same_time() {
    given("org-session", |store| async move {
        let organization = owned(&store, 1).await;
        joined(&store, 2, OWNER).await;
        store.create_session(&session(1)).await.unwrap();
        let id = session(1).session.id;
        let found = race(&store, move |store, _| async move {
            let before = store.set_session_organization(id, organization).await;
            let left = change(&store, user_id(1), (user_id(1), OWNER), None).await;
            let after = store.set_session_organization(id, organization).await;
            assert_eq!(after, Ok(false));
            assert!(before.is_ok(), "{before:?}");
            (before, left)
        })
        .await;
        let (before, left): (Vec<_>, Vec<_>) = found.into_iter().unzip();
        let winner = winner(&left, &Ok(Written::Done), &Ok(Written::Stale));
        assert_eq!(before[usize::from(winner)], Ok(true));
        assert_eq!(store.find_session_organization(id).await, Ok(None));
    });
}

#[test]
fn org_3_one_of_the_invitations_at_the_same_time_gets_the_last_place() {
    given("org-invitations", |store| async move {
        let organization = owned(&store, 1).await;
        let found = race(&store, |store, number| async move {
            invite(&store, number, &address(10 + number), MEMBER, 1).await
        })
        .await;
        let done = Ok(Invited::Done { replaced: None });
        let winner = winner(&found, &done, &Ok(Invited::MaximumOpen));
        let listed = store.list_invitations(organization, None, MANY).await;
        let ids = listed.unwrap().into_iter().map(|row| row.id);
        assert!(ids.eq([invitation_id(winner)]));
    });
}

/// Goes from the invitation `last` back through the replaced invitations. Each call has its
/// invitation and the identifier that it returned. Gives `true` if one chain contains each call
/// one time and ends with a call that replaced no invitation.
fn is_one_chain(last: InvitationId, calls: &[(InvitationId, Option<InvitationId>)]) -> bool {
    let mut open: BTreeMap<_, _> = calls.iter().copied().collect();
    let mut next = Some(last);
    while let Some(replaced) = next.and_then(|id| open.remove(&id)) {
        next = replaced;
    }
    next.is_none() && open.is_empty()
}

#[test]
fn org_3_the_chain_of_the_replaced_invitations_contains_each_call_one_time() {
    let chain = |last: u8, calls: &[(u8, Option<u8>)]| {
        let calls = calls.iter();
        let calls = calls.map(|(id, replaced)| (invitation_id(*id), replaced.map(invitation_id)));
        is_one_chain(invitation_id(last), &calls.collect::<Vec<_>>())
    };
    assert!(chain(1, &[(0, Some(2)), (1, Some(0)), (2, None)]));
    // Each call after the first one returned its own identifier.
    let own: Vec<_> = (0..CALLS).map(|n| (n, (n > 0).then_some(n))).collect();
    assert!(!chain(0, &own));
    // The calls 1 and 2 replaced each other.
    assert!(!chain(0, &[(0, None), (1, Some(2)), (2, Some(1))]));
    // The chain does not end, or it ends with an invitation of no call.
    assert!(!chain(0, &[(0, Some(1)), (1, Some(0))]));
    assert!(!chain(0, &[(0, Some(1)), (1, Some(9))]));
    // The chain starts at an invitation that a call replaced.
    assert!(!chain(0, &[(0, None), (1, Some(0))]));
}

/// Gives the calls that wrote the invitations `first`, `first + 1` and so on. Each call must have
/// written its invitation.
fn written(
    first: u8,
    found: &[Result<Invited, StoreError>],
) -> Vec<(InvitationId, Option<InvitationId>)> {
    let calls = (first..).zip(found).map(|(n, result)| {
        let Ok(Invited::Done { replaced }) = result else {
            panic!("{result:?}");
        };
        (invitation_id(n), *replaced)
    });
    calls.collect()
}

#[test]
fn org_3_each_invitation_to_one_address_at_the_same_time_replaces_a_different_one() {
    given("org-replace", |store| async move {
        let organization = owned(&store, 1).await;
        // The maximum is one. Thus a replaced invitation does not count.
        let found = race(&store, |store, number| async move {
            invite(&store, number, "new@example.com", MEMBER, 1).await
        })
        .await;
        let listed = store.list_invitations(organization, None, MANY).await;
        let pending = listed.unwrap().into_iter();
        let pending = pending.filter(|row| row.status == InvitationStatus::Pending);
        let pending: Vec<_> = pending.map(|row| row.id).collect();
        assert_eq!(pending.len(), 1);
        // A later call replaced each invitation, or the invitation is the pending one.
        assert!(
            is_one_chain(pending[0], &written(0, &found)),
            "{pending:?} {found:?}"
        );
    });
}

#[test]
fn org_3_no_invitation_to_a_member_stays_open_after_an_acceptance_at_the_same_time() {
    given("org-accept-invite", |store| async move {
        let organization = owned(&store, 1).await;
        let bob = verified(&store, 2).await;
        let first = invite(&store, 100, &address(2), MEMBER, MANY).await;
        assert_eq!(first, Ok(Invited::Done { replaced: None }));
        let found = race(&store, move |store, number| async move {
            if number == 0 {
                let accepted = accept(&store, 100, bob, MEMBER).await;
                return (Some(accepted), None);
            }
            let invited = invite(&store, number, &address(2), MEMBER, MANY).await;
            (None, Some(invited))
        })
        .await;
        let accepted = found[0].0.unwrap();
        let invited: Vec<_> = found.iter().filter_map(|call| call.1).collect();
        let listed = store.list_invitations(organization, None, MANY).await;
        let listed = listed.unwrap();
        let with = |status| {
            let rows = listed.iter().filter(move |row| row.status == status);
            rows.map(|row| row.id).collect::<Vec<_>>()
        };
        let pending = with(InvitationStatus::Pending);
        let mut calls = written(100, &[first]);
        // The acceptance is the first call, or a new invitation replaced the invitation.
        if accepted == Ok(Answered::Done) {
            assert_eq!(invited, [Ok(Invited::AlreadyMember); 7]);
            assert_eq!(pending, []);
            // The chain has only the invitation that the person accepted.
            let accepted = with(InvitationStatus::Accepted);
            assert_eq!(accepted.len(), 1);
            assert!(is_one_chain(accepted[0], &calls), "{accepted:?}");
        } else {
            assert_eq!(accepted, Ok(Answered::Closed));
            let done = |result: &_| matches!(result, Ok(Invited::Done { replaced: Some(_) }));
            assert!(invited.iter().all(done), "{invited:?}");
            assert_eq!(pending.len(), 1);
            // The chain goes from the pending invitation back to the first one.
            calls.extend(written(1, &invited));
            assert!(is_one_chain(pending[0], &calls), "{pending:?} {calls:?}");
            assert_eq!(store.count_members(organization).await, Ok(1));
        }
    });
}

#[test]
fn org_3_one_of_the_answers_to_an_invitation_at_the_same_time_wins() {
    given("org-answers", |store| async move {
        let organization = owned(&store, 1).await;
        let bob = verified(&store, 2).await;
        let invited = invite(&store, 2, &address(2), OWNER, MANY).await;
        assert_eq!(invited, Ok(Invited::Done { replaced: None }));
        let found = race(&store, move |store, number| async move {
            match number % 3 {
                0 => accept(&store, 2, bob, OWNER).await,
                1 => cancel(&store, 2).await,
                _ => {
                    let rejected = store.reject_invitation(invitation_id(2), bob, at(2)).await;
                    rejected.map(|won| {
                        if won {
                            Answered::Done
                        } else {
                            Answered::Closed
                        }
                    })
                }
            }
        })
        .await;
        let winner = winner(&found, &Ok(Answered::Done), &Ok(Answered::Closed));
        let (status, owners) = match winner % 3 {
            0 => (InvitationStatus::Accepted, 2),
            1 => (InvitationStatus::Canceled, 1),
            _ => (InvitationStatus::Rejected, 1),
        };
        let invitation = store.find_invitation(organization, invitation_id(2)).await;
        assert_eq!(invitation.unwrap().unwrap().status, status);
        assert_eq!(store.list_owners(organization).await.unwrap().len(), owners);
        // The count of the owners agrees with the result.
        let leave = change(&store, user_id(1), (user_id(1), OWNER), None).await;
        let expected = [Written::LastOwner, Written::Done][owners - 1];
        assert_eq!(leave, Ok(expected));
    });
}

#[test]
fn org_3_one_of_the_acceptances_at_the_same_time_gives_one_owner() {
    given("org-acceptances", |store| async move {
        let organization = owned(&store, 1).await;
        let bob = verified(&store, 2).await;
        let invited = invite(&store, 2, &address(2), OWNER, MANY).await;
        assert_eq!(invited, Ok(Invited::Done { replaced: None }));
        let found = race(&store, move |store, _| async move {
            accept(&store, 2, bob, OWNER).await
        })
        .await;
        winner(&found, &Ok(Answered::Done), &Ok(Answered::Closed));
        assert_eq!(store.count_members(organization).await, Ok(2));
        // The count increased one time: one owner can leave, but not the second one.
        for (user, written) in [(bob, Written::Done), (user_id(1), Written::LastOwner)] {
            let leave = change(&store, user, (user, OWNER), None).await;
            assert_eq!(leave, Ok(written));
        }
    });
}

/// An identifier with the length of an identifier that is not one. pqauth does not write it.
const NOT_AN_ID: &str = "zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz";

/// STO-3: the identifier of the replaced invitation is not readable. The batch cancels it, writes
/// the new invitation, and gives the error of the row with the result.
#[test]
fn sto_3_create_invitation_committed_gives_the_new_invitation_and_the_error_of_the_row() {
    run(async {
        let pool = memory_pool().await;
        let store = SqliteStore::new(pool.clone());
        store.migrate(at(0)).await.unwrap();
        store
            .create_user(&user(1, "user@example.com"), at(0))
            .await
            .unwrap();
        owned(&store, 1).await;
        sqlx::query(include_str!(
            "../../sql/organizations/invitation_create.sql"
        ))
        .bind(NOT_AN_ID)
        .bind(organization_id(1).to_string())
        .bind(address(2))
        .bind(user_id(1).to_string())
        .bind(digest(9).as_bytes().to_vec())
        .bind(at(1).unix_micros())
        .bind(at(1000).unix_micros())
        .execute(&pool)
        .await
        .unwrap();
        let new = NewInvitation {
            id: invitation_id(2),
            organization: organization_id(1),
            inviter: Authority {
                caller: user_id(1),
                roles: &[OWNER.to_owned()],
            },
            can_read_members: true,
            email: &Email::new(address(2)),
            roles: &[MEMBER.to_owned()],
            token_digest: &digest(2),
            created_at: at(1),
            expires_at: at(1000),
            max_open: MANY,
        };
        let created = store.create_invitation_committed(&new).await;
        let done = Invited::Done { replaced: None };
        let expected = (done, Err(StoreError::InvalidRow));
        assert_eq!(created.map(Committed::into_parts), Ok(expected));
        let found = store.find_invitation(organization_id(1), invitation_id(2));
        let status = found.await.unwrap().unwrap().status;
        assert_eq!(status, InvitationStatus::Pending);
        // The batch canceled the corrupt invitation. Thus a new invitation replaces nothing.
        let again = NewInvitation {
            id: invitation_id(3),
            token_digest: &digest(3),
            ..new
        };
        let created = store.create_invitation_committed(&again).await;
        let replaced = Invited::Done {
            replaced: Some(invitation_id(2)),
        };
        let expected = (replaced, Ok(()));
        assert_eq!(created.map(Committed::into_parts), Ok(expected));
    });
}
