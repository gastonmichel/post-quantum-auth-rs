//! The cases of `InvitationStore` (ORG-3).

use pqauth_core::ports::BoxFuture;
use pqauth_core::store::StoreError;
use pqauth_core::user::{User, UserStore as _};
use pqauth_organizations::store::{
    Acceptance, Answered, Authority, Created, InvitationKey, InvitationStatus, InvitationStore,
    Invited, MemberUpdate, NewInvitation, OWNER, OpenInvitation, OrganizationStore,
    StoredInvitation, StoredOrganization, Written,
};
use pqauth_types::{Email, InvitationId, OrganizationId, Timestamp, UserId};

use super::OrganizationFixture;
use super::fixtures::{at, digest, given_user, user};
use super::join::join_all;

/// The data that no repository function gives.
pub trait InvitationFixture: OrganizationFixture {
    /// Reads the column `source` of a membership.
    fn member_source(
        &self,
        organization: OrganizationId,
        user: UserId,
    ) -> BoxFuture<'_, Option<String>>;
}

/// The name of each case that uses the invitations (ORG-3, STO-2).
pub const INVITATIONS_CASES: &[&str] = &[
    "org_3_create_invitation_then_each_find_gives_the_same_invitation",
    "org_3_create_invitation_refuses_only_the_verified_address_of_an_active_member",
    "org_3_a_new_invitation_to_the_same_address_replaces_the_pending_one",
    "org_3_create_invitation_stops_at_the_maximum_count_of_open_invitations",
    "org_3_concurrent_creations_do_not_pass_the_maximum_count_of_open_invitations",
    "org_3_concurrent_creations_to_one_address_leave_one_pending_invitation",
    "org_3_create_invitation_refuses_an_inviter_with_different_roles",
    "org_3_cancel_invitation_changes_only_a_pending_invitation",
    "org_3_cancel_invitation_refuses_a_caller_with_different_roles",
    "api_8_list_invitations_gives_the_pages_in_sequence",
    "org_3_an_invitation_is_open_only_before_its_expiry_time",
    "org_3_an_invitation_is_open_only_with_an_active_inviter_and_organization",
    "api_8_list_open_invitations_gives_the_pages_of_one_address",
    "org_3_accept_invitation_writes_the_member_and_closes_the_invitation",
    "org_3_accept_invitation_counts_a_new_owner",
    "org_3_accept_invitation_refuses_a_user_without_the_verified_address",
    "org_3_accept_invitation_refuses_an_inviter_with_different_roles",
    "org_3_accept_invitation_refuses_an_invitation_that_is_not_open",
    "org_3_accept_invitation_refuses_a_deleted_user_inviter_and_organization",
    "org_3_accept_invitation_keeps_the_roles_of_a_member",
    "org_3_two_acceptances_at_the_same_time_give_one_member",
    "org_3_reject_invitation_changes_only_an_open_invitation_to_the_user",
    "org_3_reject_invitation_refuses_an_inviter_and_an_organization_that_are_not_active",
    "sto_9_delete_expired_invitations_deletes_each_state_in_batches",
    "sto_14_the_purge_of_the_inviter_keeps_the_invitation_with_no_inviter",
    "sto_19_the_purge_plan_of_an_organization_counts_the_invitations_and_their_roles",
    "sto_19_the_purge_plan_of_a_user_has_no_invitation",
];

const ADMIN: &str = "admin";
const MEMBER: &str = "member";
const MANY: u32 = 100;
/// The expiry time of the invitations of the cases, in seconds.
const EXPIRY: i64 = 1_000;

/// An identifier that no user of the fixtures has. The two kinds have one table of principals.
fn organization_id(n: u8) -> OrganizationId {
    OrganizationId::new(at(0), [100 + n; 10]).unwrap()
}

fn invitation_id(n: u8) -> InvitationId {
    InvitationId::new(at(0), [n; 10]).unwrap()
}

fn organization(n: u8) -> StoredOrganization {
    StoredOrganization {
        id: organization_id(n),
        name: format!("Organization {n} é"),
        slug: format!("organization-{n}"),
        logo_url: Some(format!("https://example.com/{n}.png")),
        created_at: at(i64::from(n)),
        updated_at: at(i64::from(n)),
    }
}

async fn given_organization<S: OrganizationStore>(
    store: &S,
    n: u8,
    owner: UserId,
) -> OrganizationId {
    let organization = organization(n);
    let written = store.create_organization(&organization, owner, MANY).await;
    assert_eq!(written, Ok(Created::Done));
    organization.id
}

fn roles(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

fn address(n: u8) -> Email {
    Email::new(format!("user{n}@example.com"))
}

/// The invitation `n` of `inviter` with the roles `by`.
struct Invitation {
    id: InvitationId,
    organization: OrganizationId,
    inviter: (UserId, Vec<String>),
    can_read_members: bool,
    email: Email,
    roles: Vec<String>,
    digest: u8,
    expires_at: Timestamp,
    max_open: u32,
}

impl Invitation {
    /// The invitation `n` of an owner to the address of the user `to` with the role member.
    fn new(n: u8, organization: OrganizationId, inviter: UserId, to: u8) -> Self {
        Self {
            id: invitation_id(n),
            organization,
            inviter: (inviter, roles(&[OWNER])),
            can_read_members: false,
            email: address(to),
            roles: roles(&[MEMBER]),
            digest: n,
            expires_at: at(EXPIRY),
            max_open: MANY,
        }
    }

    fn with_roles(mut self, names: &[&str]) -> Self {
        self.roles = roles(names);
        self
    }

    async fn write<S: InvitationStore>(&self, store: &S) -> Result<Invited, StoreError> {
        let new = NewInvitation {
            id: self.id,
            organization: self.organization,
            inviter: Authority {
                caller: self.inviter.0,
                roles: &self.inviter.1,
            },
            can_read_members: self.can_read_members,
            email: &self.email,
            roles: &self.roles,
            token_digest: &digest(self.digest),
            created_at: at(10),
            expires_at: self.expires_at,
            max_open: self.max_open,
        };
        store.create_invitation(&new).await
    }

    async fn given<S: InvitationStore>(self, store: &S) -> InvitationId {
        let written = self.write(store).await;
        assert!(matches!(written, Ok(Invited::Done { .. })), "{written:?}");
        self.id
    }

    /// The invitation as `user` accepts it at the time `now`.
    async fn accept<S: InvitationStore>(&self, store: &S, user: UserId, now: i64) -> Answered {
        let acceptance = Acceptance {
            invitation: self.id,
            organization: self.organization,
            inviter: Authority {
                caller: self.inviter.0,
                roles: &self.inviter.1,
            },
            user,
            roles: &self.roles,
            now: at(now),
        };
        store.accept_invitation(&acceptance).await.unwrap()
    }
}

async fn status_of<S: InvitationStore>(
    store: &S,
    organization: OrganizationId,
    invitation: InvitationId,
) -> InvitationStatus {
    let found = store.find_invitation(organization, invitation).await;
    found.unwrap().unwrap().status
}

async fn roles_of<S: OrganizationStore>(
    store: &S,
    organization: OrganizationId,
    user: UserId,
) -> Option<Vec<String>> {
    let member = store.find_member(organization, user).await.unwrap();
    member.map(|member| member.roles)
}

async fn is_open<S: InvitationStore>(store: &S, id: InvitationId, now: i64) -> bool {
    let found = store.find_open_invitation(InvitationKey::Id(id), at(now));
    found.await.unwrap().is_some()
}

/// Removes the member, or gives the new roles.
async fn change_member<S: OrganizationStore>(
    store: &S,
    organization: OrganizationId,
    owner: UserId,
    (member, from): (UserId, &[&str]),
    to: Option<&[&str]>,
) {
    let to = to.map(roles);
    let update = MemberUpdate {
        organization,
        authority: Authority {
            caller: owner,
            roles: &roles(&[OWNER]),
        },
        member,
        roles: &roles(from),
        new_roles: to.as_deref(),
    };
    assert_eq!(store.update_member(&update).await, Ok(Written::Done));
}

/// ORG-3: each function gives the invitation that the caller wrote, with the lowercase form of
/// the address. A different organization does not have it.
pub async fn org_3_create_invitation_then_each_find_gives_the_same_invitation<
    S: InvitationFixture,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let org = given_organization(store, 1, ada.id).await;
    let other = given_organization(store, 2, ada.id).await;
    let mut new = Invitation::new(1, org, ada.id, 2).with_roles(&[ADMIN, MEMBER]);
    new.email = Email::new("User2@Example.com");
    assert_eq!(new.write(store).await, Ok(Invited::Done { replaced: None }));
    let expected = StoredInvitation {
        id: new.id,
        organization_id: org,
        email: address(2),
        roles: roles(&[ADMIN, MEMBER]),
        inviter_id: Some(ada.id),
        status: InvitationStatus::Pending,
        created_at: at(10),
        expires_at: at(EXPIRY),
    };
    let found = store.find_invitation(org, new.id).await;
    assert_eq!(found, Ok(Some(expected.clone())));
    let list = store.list_invitations(org, None, MANY).await;
    assert_eq!(list, Ok(vec![expected]));
    let open = OpenInvitation {
        id: new.id,
        organization: organization(1),
        email: address(2),
        roles: roles(&[ADMIN, MEMBER]),
        inviter_id: ada.id,
        inviter_name: ada.name.clone(),
        inviter_roles: roles(&[OWNER]),
        created_at: at(10),
        expires_at: at(EXPIRY),
    };
    let token = digest(1);
    for key in [InvitationKey::Token(&token), InvitationKey::Id(new.id)] {
        let found = store.find_open_invitation(key, at(11)).await;
        assert_eq!(found, Ok(Some(open.clone())), "{key:?}");
    }
    let to = Email::new("USER2@example.com");
    let list = store.list_open_invitations(&to, at(11), None, MANY).await;
    assert_eq!(list, Ok(vec![open]));
    // A different organization, identifier, token and address.
    assert_eq!(store.find_invitation(other, new.id).await, Ok(None));
    assert_eq!(store.list_invitations(other, None, MANY).await, Ok(vec![]));
    assert!(!is_open(store, invitation_id(9), 11).await);
    let wrong = digest(9);
    let found = store.find_open_invitation(InvitationKey::Token(&wrong), at(11));
    assert_eq!(found.await, Ok(None));
    let to = address(3);
    let list = store.list_open_invitations(&to, at(11), None, MANY);
    assert_eq!(list.await, Ok(vec![]));
}

/// ORG-3: the answer `already_exists` needs the verified address of an active member, and an
/// inviter who can read the members. The refused creation changes no row.
pub async fn org_3_create_invitation_refuses_only_the_verified_address_of_an_active_member<
    S: InvitationFixture,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    given_user(store, 3).await;
    let eve = User {
        email_verified_at: None,
        ..user(4, Some("user4@example.com"))
    };
    store.create_user(&eve, at(0)).await.unwrap();
    let org = given_organization(store, 1, ada.id).await;
    let other = given_organization(store, 2, ada.id).await;
    let earlier = Invitation::new(1, org, ada.id, 2).given(store).await;
    for id in [bob.id, eve.id] {
        case.insert_member(org, id, &[MEMBER], at(1)).await;
    }
    let create = async |n, org, email: &str, can_read_members| {
        let mut new = Invitation::new(n, org, ada.id, 2);
        new.email = Email::new(email);
        new.can_read_members = can_read_members;
        new.write(store).await
    };
    let refused = Ok(Invited::AlreadyMember);
    assert_eq!(create(2, org, "user2@example.com", true).await, refused);
    assert_eq!(create(2, org, "User2@Example.com", true).await, refused);
    let found = store.find_invitation(org, invitation_id(2)).await;
    assert_eq!(found, Ok(None));
    assert!(is_open(store, earlier, 10).await);
    let new = Ok(Invited::Done { replaced: None });
    assert_eq!(create(3, other, "user2@example.com", true).await, new);
    let no_member = create(4, org, "user3@example.com", true).await;
    assert_eq!(no_member, new);
    let not_verified = create(5, org, "user4@example.com", true).await;
    assert_eq!(not_verified, new);
    // The result does not tell this inviter that the address has a member.
    let replaced = Some(earlier);
    let usual = create(6, org, "user2@example.com", false).await;
    assert_eq!(usual, Ok(Invited::Done { replaced }));
    assert_eq!(store.delete_user(bob.id, at(2)).await, Ok(true));
    let replaced = Some(invitation_id(6));
    let deleted = create(7, org, "user2@example.com", true).await;
    assert_eq!(deleted, Ok(Invited::Done { replaced }));
}

/// ORG-3: the earlier link stops. An invitation of a different organization stays. The batch
/// also replaces a pending invitation that expired.
pub async fn org_3_a_new_invitation_to_the_same_address_replaces_the_pending_one<
    S: InvitationFixture,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let org = given_organization(store, 1, ada.id).await;
    let other = given_organization(store, 2, ada.id).await;
    let first = Invitation::new(1, org, ada.id, 2).given(store).await;
    let elsewhere = Invitation::new(2, other, ada.id, 2).given(store).await;
    let mut second = Invitation::new(3, org, ada.id, 2);
    second.email = Email::new("USER2@example.com");
    second.expires_at = at(11);
    let replaced = Some(first);
    assert_eq!(second.write(store).await, Ok(Invited::Done { replaced }));
    assert_eq!(
        status_of(store, org, first).await,
        InvitationStatus::Canceled
    );
    assert!(!is_open(store, first, 10).await);
    assert!(is_open(store, second.id, 10).await);
    assert!(is_open(store, elsewhere, 10).await);
    // The second one expired at 11. It is still pending.
    let third = Invitation::new(4, org, ada.id, 2);
    let replaced = Some(second.id);
    assert_eq!(third.write(store).await, Ok(Invited::Done { replaced }));
    // A closed invitation stays in its state.
    let fourth = Invitation::new(5, org, ada.id, 2);
    let replaced = Some(third.id);
    assert_eq!(fourth.write(store).await, Ok(Invited::Done { replaced }));
}

/// ORG-3: a replaced, a closed and an expired invitation do not count. A refused creation
/// writes nothing, and the pending invitation to the address stays.
pub async fn org_3_create_invitation_stops_at_the_maximum_count_of_open_invitations<
    S: InvitationFixture,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let org = given_organization(store, 1, ada.id).await;
    let other = given_organization(store, 2, ada.id).await;
    Invitation::new(1, other, ada.id, 2).given(store).await;
    let mut expired = Invitation::new(2, org, ada.id, 3);
    // The time of the creations is 10.
    expired.expires_at = at(10);
    expired.given(store).await;
    let create = async |n, to| {
        let mut new = Invitation::new(n, org, ada.id, to);
        new.max_open = 2;
        new.write(store).await.unwrap()
    };
    let new = Invited::Done { replaced: None };
    assert_eq!(create(3, 4).await, new);
    assert_eq!(create(4, 5).await, new);
    assert_eq!(create(5, 6).await, Invited::MaximumOpen);
    let found = store.find_invitation(org, invitation_id(5)).await;
    assert_eq!(found, Ok(None));
    let replaced = Some(invitation_id(4));
    assert_eq!(create(6, 5).await, Invited::Done { replaced });
    let by = Authority {
        caller: ada.id,
        roles: &roles(&[OWNER]),
    };
    let canceled = store.cancel_invitation(org, invitation_id(3), by).await;
    assert_eq!(canceled, Ok(Answered::Done));
    assert_eq!(create(7, 7).await, new);
    // The maximum became smaller. The pending invitation to the address must stay.
    let mut last = Invitation::new(8, org, ada.id, 7);
    last.max_open = 1;
    assert_eq!(last.write(store).await, Ok(Invited::MaximumOpen));
    assert!(is_open(store, invitation_id(7), 10).await);
}

/// ORG-3, STO-3: the batch locks the organization.
pub async fn org_3_concurrent_creations_do_not_pass_the_maximum_count_of_open_invitations<
    S: InvitationFixture,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let org = given_organization(store, 1, ada.id).await;
    let rows: Vec<_> = (1..=4)
        .map(|n| {
            let mut new = Invitation::new(n, org, ada.id, 10 + n);
            new.max_open = 2;
            new
        })
        .collect();
    let written = join_all(rows.iter().map(|row| row.write(store)).collect()).await;
    let new = Ok(Invited::Done { replaced: None });
    let done = written.iter().filter(|result| **result == new).count();
    assert_eq!(done, 2, "{written:?}");
    let list = store.list_invitations(org, None, MANY).await.unwrap();
    assert_eq!(list.len(), 2);
}

/// ORG-3: two creations to one address leave one pending invitation.
pub async fn org_3_concurrent_creations_to_one_address_leave_one_pending_invitation<
    S: InvitationFixture,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let org = given_organization(store, 1, ada.id).await;
    let rows: Vec<_> = (1..=3)
        .map(|n| Invitation::new(n, org, ada.id, 2))
        .collect();
    let written = join_all(rows.iter().map(|row| row.write(store)).collect()).await;
    for result in written {
        assert!(matches!(result, Ok(Invited::Done { .. })), "{result:?}");
    }
    let list = store.list_invitations(org, None, MANY).await.unwrap();
    assert_eq!(list.len(), 3);
    let pending = list
        .iter()
        .filter(|row| row.status == InvitationStatus::Pending);
    assert_eq!(pending.count(), 1);
}

/// ORG-3: the batch compares the roles of the inviter. A person who is not a member, a deleted
/// inviter and a deleted organization give the same result.
pub async fn org_3_create_invitation_refuses_an_inviter_with_different_roles<
    S: InvitationFixture,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let eve = given_user(store, 3).await;
    let org = given_organization(store, 1, ada.id).await;
    case.insert_member(org, bob.id, &[ADMIN], at(1)).await;
    let create = async |by: UserId, names: &[&str]| {
        let mut new = Invitation::new(1, org, by, 9);
        new.inviter.1 = roles(names);
        new.write(store).await.unwrap()
    };
    assert_eq!(create(bob.id, &[MEMBER]).await, Invited::Stale);
    assert_eq!(create(bob.id, &[ADMIN, MEMBER]).await, Invited::Stale);
    assert_eq!(create(eve.id, &[]).await, Invited::Stale);
    assert_eq!(store.delete_user(bob.id, at(2)).await, Ok(true));
    assert_eq!(create(bob.id, &[ADMIN]).await, Invited::Stale);
    let deleted = store.delete_organization(org, None, at(3)).await;
    assert_eq!(deleted, Ok(Written::Done));
    assert_eq!(create(ada.id, &[OWNER]).await, Invited::Stale);
    assert_eq!(store.restore_organization(org).await, Ok(true));
    assert_eq!(store.list_invitations(org, None, MANY).await, Ok(vec![]));
}

/// ORG-3: a canceled invitation does not operate. An invitation that expired can be canceled.
pub async fn org_3_cancel_invitation_changes_only_a_pending_invitation<S: InvitationFixture>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let org = given_organization(store, 1, ada.id).await;
    let other = given_organization(store, 2, ada.id).await;
    let owner = roles(&[OWNER]);
    let cancel = async |org, id| {
        let by = Authority {
            caller: ada.id,
            roles: &owner,
        };
        store.cancel_invitation(org, id, by).await.unwrap()
    };
    let id = Invitation::new(1, org, ada.id, 3).given(store).await;
    assert_eq!(cancel(other, id).await, Answered::Closed);
    assert!(is_open(store, id, 11).await);
    assert_eq!(cancel(org, id).await, Answered::Done);
    assert_eq!(status_of(store, org, id).await, InvitationStatus::Canceled);
    assert!(!is_open(store, id, 11).await);
    assert_eq!(cancel(org, id).await, Answered::Closed);
    let accepted = Invitation::new(2, org, ada.id, 2);
    accepted.write(store).await.unwrap();
    assert_eq!(accepted.accept(store, bob.id, 11).await, Answered::Done);
    assert_eq!(cancel(org, accepted.id).await, Answered::Closed);
    let status = status_of(store, org, accepted.id).await;
    assert_eq!(status, InvitationStatus::Accepted);
    let mut expired = Invitation::new(3, org, ada.id, 4);
    expired.expires_at = at(0);
    let expired = expired.given(store).await;
    assert_eq!(cancel(org, expired).await, Answered::Done);
    assert_eq!(cancel(org, invitation_id(9)).await, Answered::Closed);
}

/// ORG-3: the batch compares the roles of the caller.
pub async fn org_3_cancel_invitation_refuses_a_caller_with_different_roles<S: InvitationFixture>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let org = given_organization(store, 1, ada.id).await;
    case.insert_member(org, bob.id, &[MEMBER], at(1)).await;
    let id = Invitation::new(1, org, ada.id, 3).given(store).await;
    let admin = roles(&[ADMIN]);
    let by = Authority {
        caller: bob.id,
        roles: &admin,
    };
    let canceled = store.cancel_invitation(org, id, by).await;
    assert_eq!(canceled, Ok(Answered::Stale));
    assert!(is_open(store, id, 11).await);
}

/// API-8, ORG-3: the list has each state. The limit applies to the invitations and not to the
/// rows of the roles. The store shows no invitation of a deleted organization.
pub async fn api_8_list_invitations_gives_the_pages_in_sequence<S: InvitationFixture>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let org = given_organization(store, 1, ada.id).await;
    for n in [3, 1, 4, 2] {
        // Each two of them have one address. Thus two are canceled.
        Invitation::new(n, org, ada.id, 10 + n % 2)
            .with_roles(&[ADMIN, MEMBER])
            .given(store)
            .await;
    }
    let list = async |after, limit| {
        let rows = store.list_invitations(org, after, limit).await.unwrap();
        assert!(rows.iter().all(|row| row.roles == roles(&[ADMIN, MEMBER])));
        rows.iter().map(|row| row.id).collect::<Vec<_>>()
    };
    let ids = [1, 2, 3, 4].map(invitation_id);
    assert_eq!(list(None, MANY).await, ids);
    assert_eq!(list(None, 3).await, ids[..3]);
    assert_eq!(list(Some(ids[1]), 1).await, ids[2..3]);
    assert_eq!(list(Some(ids[3]), MANY).await, []);
    let deleted = store.delete_organization(org, None, at(3)).await;
    assert_eq!(deleted, Ok(Written::Done));
    assert_eq!(list(None, MANY).await, []);
    assert_eq!(store.find_invitation(org, ids[1]).await, Ok(None));
}

/// ORG-3: an invitation stops at its expiry time, for a token, an identifier and the list.
pub async fn org_3_an_invitation_is_open_only_before_its_expiry_time<S: InvitationFixture>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let org = given_organization(store, 1, ada.id).await;
    let id = Invitation::new(1, org, ada.id, 2).given(store).await;
    let token = digest(1);
    for (now, is_open) in [(EXPIRY - 1, true), (EXPIRY, false), (EXPIRY + 1, false)] {
        for key in [InvitationKey::Token(&token), InvitationKey::Id(id)] {
            let found = store.find_open_invitation(key, at(now)).await.unwrap();
            assert_eq!(found.is_some(), is_open, "{now} {key:?}");
        }
        let to = address(2);
        let list = store.list_open_invitations(&to, at(now), None, MANY);
        assert_eq!(list.await.unwrap().len(), usize::from(is_open), "{now}");
    }
    // The state does not change.
    assert_eq!(status_of(store, org, id).await, InvitationStatus::Pending);
}

/// ORG-3, STO-19: an inviter who leaves or who is deleted, and a deleted organization, stop the
/// invitation. The roles of the inviter are the roles at the time of the read.
pub async fn org_3_an_invitation_is_open_only_with_an_active_inviter_and_organization<
    S: InvitationFixture,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let org = given_organization(store, 1, ada.id).await;
    case.insert_member(org, bob.id, &[ADMIN], at(1)).await;
    let mut new = Invitation::new(1, org, bob.id, 3);
    new.inviter.1 = roles(&[ADMIN]);
    let id = new.given(store).await;
    let listed = async || {
        let to = address(3);
        let list = store.list_open_invitations(&to, at(11), None, MANY);
        let listed = list.await.unwrap().len();
        assert_eq!(listed == 1, is_open(store, id, 11).await);
        listed == 1
    };
    assert!(listed().await);
    assert_eq!(store.delete_user(bob.id, at(2)).await, Ok(true));
    assert!(!listed().await);
    assert_eq!(store.restore_user(bob.id).await, Ok(true));
    assert!(listed().await);
    let deleted = store.delete_organization(org, None, at(3)).await;
    assert_eq!(deleted, Ok(Written::Done));
    assert!(!listed().await);
    assert_eq!(store.restore_organization(org).await, Ok(true));
    let to: &[&str] = &[MEMBER];
    change_member(store, org, ada.id, (bob.id, &[ADMIN]), Some(to)).await;
    let found = store.find_open_invitation(InvitationKey::Id(id), at(11));
    assert_eq!(found.await.unwrap().unwrap().inviter_roles, [MEMBER]);
    change_member(store, org, ada.id, (bob.id, &[MEMBER]), None).await;
    assert!(!listed().await);
}

/// API-8, ORG-3: the list has the open invitations of each organization to one address.
pub async fn api_8_list_open_invitations_gives_the_pages_of_one_address<S: InvitationFixture>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    for n in 1..=4 {
        let org = given_organization(store, n, ada.id).await;
        // Two roles of the inviter and two roles of the invitation.
        case.insert_member(org, bob.id, &[ADMIN, MEMBER], at(1))
            .await;
        let mut new = Invitation::new(5 - n, org, bob.id, 3).with_roles(&[ADMIN, MEMBER]);
        new.inviter.1 = roles(&[ADMIN, MEMBER]);
        new.given(store).await;
        Invitation::new(10 + n, org, ada.id, 4).given(store).await;
    }
    let list = async |after, limit| {
        let to = address(3);
        let rows = store.list_open_invitations(&to, at(11), after, limit);
        let rows = rows.await.unwrap();
        for row in &rows {
            assert_eq!(row.roles, [ADMIN, MEMBER]);
            assert_eq!(row.inviter_roles, [ADMIN, MEMBER]);
        }
        rows.iter().map(|row| row.id).collect::<Vec<_>>()
    };
    let ids = [1, 2, 3, 4].map(invitation_id);
    assert_eq!(list(None, MANY).await, ids);
    assert_eq!(list(None, 2).await, ids[..2]);
    assert_eq!(list(Some(ids[1]), 1).await, ids[2..3]);
    assert_eq!(list(Some(ids[3]), MANY).await, []);
}

/// ORG-3: one batch claims the invitation and writes the member, the roles and the source.
pub async fn org_3_accept_invitation_writes_the_member_and_closes_the_invitation<
    S: InvitationFixture,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let org = given_organization(store, 1, ada.id).await;
    let new = Invitation::new(1, org, ada.id, 2).with_roles(&[ADMIN, MEMBER]);
    new.write(store).await.unwrap();
    assert_eq!(new.accept(store, bob.id, 20).await, Answered::Done);
    let member = store.find_member(org, bob.id).await.unwrap().unwrap();
    assert_eq!(member.roles, [ADMIN, MEMBER]);
    assert_eq!(member.created_at, at(20));
    let source = case.member_source(org, bob.id).await;
    assert_eq!(source.as_deref(), Some("invitation"));
    let source = case.member_source(org, ada.id).await;
    assert_eq!(source.as_deref(), Some("manual"));
    assert_eq!(
        status_of(store, org, new.id).await,
        InvitationStatus::Accepted
    );
    assert_eq!(case.owner_count(org).await, Some(1));
    assert!(!is_open(store, new.id, 20).await);
    // The invitation operates one time, also after the member leaves.
    change_member(store, org, ada.id, (bob.id, &[ADMIN, MEMBER]), None).await;
    assert_eq!(new.accept(store, bob.id, 21).await, Answered::Closed);
    assert_eq!(roles_of(store, org, bob.id).await, None);
}

/// ORG-3, ORG-4: the count of the owners has the new owner. Thus the first owner can leave.
pub async fn org_3_accept_invitation_counts_a_new_owner<S: InvitationFixture>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let org = given_organization(store, 1, ada.id).await;
    let new = Invitation::new(1, org, ada.id, 2).with_roles(&[MEMBER, OWNER]);
    new.write(store).await.unwrap();
    assert_eq!(new.accept(store, bob.id, 20).await, Answered::Done);
    assert_eq!(case.owner_count(org).await, Some(2));
    change_member(store, org, ada.id, (ada.id, &[OWNER]), None).await;
    assert_eq!(case.owner_count(org).await, Some(1));
}

/// ORG-3: a different address and an address that is not verified cannot claim the invitation.
pub async fn org_3_accept_invitation_refuses_a_user_without_the_verified_address<
    S: InvitationFixture,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let eve = given_user(store, 3).await;
    let bob = User {
        email_verified_at: None,
        ..user(2, Some("User2@example.com"))
    };
    store.create_user(&bob, at(0)).await.unwrap();
    let nobody = user(4, None);
    store.create_user(&nobody, at(0)).await.unwrap();
    let org = given_organization(store, 1, ada.id).await;
    let new = Invitation::new(1, org, ada.id, 2).with_roles(&[OWNER]);
    new.write(store).await.unwrap();
    for id in [eve.id, bob.id, nobody.id] {
        assert_eq!(new.accept(store, id, 20).await, Answered::Closed);
        assert_eq!(roles_of(store, org, id).await, None);
        assert_eq!(store.reject_invitation(new.id, id, at(20)).await, Ok(false));
    }
    assert_eq!(case.owner_count(org).await, Some(1));
    assert!(is_open(store, new.id, 20).await);
    // The address of the user becomes verified. The function also writes the address.
    let verified = store.set_user_email(bob.id, &address(2), at(21)).await;
    assert!(verified.unwrap().is_some());
    assert_eq!(new.accept(store, bob.id, 22).await, Answered::Done);
}

/// ORG-3: the batch compares the roles of the inviter with the roles that the feature examined.
pub async fn org_3_accept_invitation_refuses_an_inviter_with_different_roles<
    S: InvitationFixture,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let eve = given_user(store, 3).await;
    let org = given_organization(store, 1, ada.id).await;
    case.insert_member(org, bob.id, &[ADMIN], at(1)).await;
    let mut new = Invitation::new(1, org, bob.id, 3);
    new.inviter.1 = roles(&[ADMIN]);
    new.write(store).await.unwrap();
    let to: &[&str] = &[MEMBER];
    change_member(store, org, ada.id, (bob.id, &[ADMIN]), Some(to)).await;
    assert_eq!(new.accept(store, eve.id, 20).await, Answered::Stale);
    change_member(store, org, ada.id, (bob.id, &[MEMBER]), None).await;
    assert_eq!(new.accept(store, eve.id, 20).await, Answered::Stale);
    assert_eq!(roles_of(store, org, eve.id).await, None);
    let status = status_of(store, org, new.id).await;
    assert_eq!(status, InvitationStatus::Pending);
}

/// ORG-3: an expired, a canceled and a rejected invitation, and one of a different organization.
pub async fn org_3_accept_invitation_refuses_an_invitation_that_is_not_open<
    S: InvitationFixture,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let org = given_organization(store, 1, ada.id).await;
    let other = given_organization(store, 2, ada.id).await;
    let mut new = Invitation::new(1, org, ada.id, 2);
    new.write(store).await.unwrap();
    assert_eq!(new.accept(store, bob.id, EXPIRY).await, Answered::Closed);
    new.organization = other;
    assert_eq!(new.accept(store, bob.id, 20).await, Answered::Closed);
    new.organization = org;
    let rejected = store.reject_invitation(new.id, bob.id, at(20)).await;
    assert_eq!(rejected, Ok(true));
    assert_eq!(new.accept(store, bob.id, 20).await, Answered::Closed);
    let new = Invitation::new(2, org, ada.id, 2);
    new.write(store).await.unwrap();
    Invitation::new(3, org, ada.id, 2).given(store).await;
    assert_eq!(new.accept(store, bob.id, 20).await, Answered::Closed);
    for organization in [org, other] {
        assert_eq!(roles_of(store, organization, bob.id).await, None);
    }
}

/// STO-19: a deleted principal stops the acceptance.
pub async fn org_3_accept_invitation_refuses_a_deleted_user_inviter_and_organization<
    S: InvitationFixture,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let eve = given_user(store, 3).await;
    let org = given_organization(store, 1, ada.id).await;
    case.insert_member(org, bob.id, &[OWNER], at(1)).await;
    let new = Invitation::new(1, org, bob.id, 3);
    new.write(store).await.unwrap();
    assert_eq!(store.delete_user(eve.id, at(2)).await, Ok(true));
    // A store that locks the principals gives `Stale` for this user. The others give `Closed`.
    let refused = new.accept(store, eve.id, 20).await;
    assert!(matches!(refused, Answered::Stale | Answered::Closed));
    let rejected = store.reject_invitation(new.id, eve.id, at(20)).await;
    assert_eq!(rejected, Ok(false));
    assert_eq!(store.restore_user(eve.id).await, Ok(true));
    assert_eq!(store.delete_user(bob.id, at(2)).await, Ok(true));
    assert_eq!(new.accept(store, eve.id, 20).await, Answered::Stale);
    assert_eq!(store.restore_user(bob.id).await, Ok(true));
    let deleted = store.delete_organization(org, None, at(3)).await;
    assert_eq!(deleted, Ok(Written::Done));
    assert_eq!(new.accept(store, eve.id, 20).await, Answered::Stale);
    assert_eq!(store.restore_organization(org).await, Ok(true));
    assert_eq!(new.accept(store, eve.id, 20).await, Answered::Done);
}

/// ORG-3: the roles of a member do not change, and the invitation stays open.
pub async fn org_3_accept_invitation_keeps_the_roles_of_a_member<S: InvitationFixture>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let org = given_organization(store, 1, ada.id).await;
    case.insert_member(org, bob.id, &[MEMBER], at(1)).await;
    let new = Invitation::new(1, org, ada.id, 2).with_roles(&[OWNER]);
    new.write(store).await.unwrap();
    assert_eq!(new.accept(store, bob.id, 20).await, Answered::AlreadyMember);
    assert_eq!(roles_of(store, org, bob.id).await, Some(roles(&[MEMBER])));
    assert_eq!(case.owner_count(org).await, Some(1));
    assert_eq!(
        status_of(store, org, new.id).await,
        InvitationStatus::Pending
    );
}

/// ORG-3: two acceptances at the same time give one member, and the count changes one time.
pub async fn org_3_two_acceptances_at_the_same_time_give_one_member<S: InvitationFixture>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let org = given_organization(store, 1, ada.id).await;
    let new = Invitation::new(1, org, ada.id, 2).with_roles(&[OWNER]);
    new.write(store).await.unwrap();
    let answers = (0..3).map(|_| new.accept(store, bob.id, 20)).collect();
    let mut answers = join_all(answers).await;
    answers.sort_by_key(|answer| *answer != Answered::Done);
    assert_eq!(
        answers,
        [Answered::Done, Answered::Closed, Answered::Closed]
    );
    assert_eq!(case.owner_count(org).await, Some(2));
    assert_eq!(store.count_members(org).await, Ok(2));
}

/// ORG-3: the invited person rejects the invitation one time, before its expiry time.
pub async fn org_3_reject_invitation_changes_only_an_open_invitation_to_the_user<
    S: InvitationFixture,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let org = given_organization(store, 1, ada.id).await;
    let id = Invitation::new(1, org, ada.id, 2).given(store).await;
    let reject = async |user, now| store.reject_invitation(id, user, at(now)).await.unwrap();
    assert!(!reject(ada.id, 20).await);
    assert!(!reject(bob.id, EXPIRY).await);
    assert!(is_open(store, id, 20).await);
    assert!(reject(bob.id, EXPIRY - 1).await);
    assert_eq!(status_of(store, org, id).await, InvitationStatus::Rejected);
    assert!(!reject(bob.id, 20).await);
    assert!(!is_open(store, id, 20).await);
}

/// ORG-3, STO-19: an invitation that does not operate cannot be rejected. The refused statement
/// changes no row.
pub async fn org_3_reject_invitation_refuses_an_inviter_and_an_organization_that_are_not_active<
    S: InvitationFixture,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let eve = given_user(store, 3).await;
    let org = given_organization(store, 1, ada.id).await;
    let other = given_organization(store, 2, ada.id).await;
    case.insert_member(org, bob.id, &[ADMIN], at(1)).await;
    // The membership of the inviter in a different organization gives nothing.
    case.insert_member(other, bob.id, &[ADMIN], at(1)).await;
    let mut new = Invitation::new(1, org, bob.id, 3);
    new.inviter.1 = roles(&[ADMIN]);
    let id = new.given(store).await;
    let refused = async |state| {
        let rejected = store.reject_invitation(id, eve.id, at(20)).await;
        assert_eq!(rejected, Ok(false), "{state}");
    };
    let deleted = store.delete_organization(org, None, at(3)).await;
    assert_eq!(deleted, Ok(Written::Done));
    refused("the organization is deleted").await;
    assert_eq!(store.restore_organization(org).await, Ok(true));
    assert_eq!(store.delete_user(bob.id, at(4)).await, Ok(true));
    refused("the inviter is deleted").await;
    assert_eq!(store.restore_user(bob.id).await, Ok(true));
    change_member(store, org, ada.id, (bob.id, &[ADMIN]), None).await;
    refused("the inviter left").await;
    case.insert_member(org, bob.id, &[ADMIN], at(5)).await;
    assert!(is_open(store, id, 20).await);
    assert_eq!(store.delete_user(bob.id, at(6)).await, Ok(true));
    assert_eq!(store.purge_user(bob.id).await, Ok(true));
    refused("the purge removed the inviter").await;
    assert_eq!(status_of(store, org, id).await, InvitationStatus::Pending);
}

/// STO-9: the maintenance call deletes the invitations of each state.
pub async fn sto_9_delete_expired_invitations_deletes_each_state_in_batches<
    S: InvitationFixture,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let org = given_organization(store, 1, ada.id).await;
    // The first one is canceled, because the second one has the same address.
    for (n, to, expiry) in [(1, 5, 100), (2, 5, 101), (3, 6, 102), (4, 7, 103)] {
        let mut new = Invitation::new(n, org, ada.id, to);
        new.expires_at = at(expiry);
        new.given(store).await;
    }
    let delete = async |before, limit| {
        let deleted = store.delete_expired_invitations(at(before), limit);
        deleted.await.unwrap()
    };
    assert_eq!(delete(99, MANY).await, 0);
    assert_eq!(delete(102, 2).await, 2);
    assert_eq!(delete(102, 2).await, 1);
    assert_eq!(delete(102, 2).await, 0);
    let list = store.list_invitations(org, None, MANY).await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, invitation_id(4));
}

/// STO-14, ORG-3: the column `inviter_id` is empty after the purge of the inviter. The
/// invitation stays in the list, and it does not operate.
pub async fn sto_14_the_purge_of_the_inviter_keeps_the_invitation_with_no_inviter<
    S: InvitationFixture,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let org = given_organization(store, 1, ada.id).await;
    case.insert_member(org, bob.id, &[ADMIN], at(1)).await;
    let mut new = Invitation::new(1, org, bob.id, 3);
    new.inviter.1 = roles(&[ADMIN]);
    let id = new.given(store).await;
    assert_eq!(store.delete_user(bob.id, at(2)).await, Ok(true));
    assert_eq!(store.purge_user(bob.id).await, Ok(true));
    let found = store.find_invitation(org, id).await.unwrap().unwrap();
    assert_eq!(found.inviter_id, None);
    assert_eq!(found.status, InvitationStatus::Pending);
    assert_eq!(found.roles, [MEMBER]);
    assert!(!is_open(store, id, 11).await);
}

/// STO-14, STO-19: the plan has the two tables, and the purge deletes their rows.
pub async fn sto_19_the_purge_plan_of_an_organization_counts_the_invitations_and_their_roles<
    S: InvitationFixture,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let org = given_organization(store, 1, ada.id).await;
    let other = given_organization(store, 2, ada.id).await;
    for (n, org, names) in [
        (1, org, [ADMIN, MEMBER].as_slice()),
        (2, org, &[MEMBER]),
        (3, other, &[MEMBER]),
    ] {
        let new = Invitation::new(n, org, ada.id, 10 + n).with_roles(names);
        new.given(store).await;
    }
    let deleted = store.delete_organization(org, None, at(4)).await;
    assert_eq!(deleted, Ok(Written::Done));
    let plan = store.count_organization_purge(org).await.unwrap().unwrap();
    let rows = |table| {
        let mut rows = plan.iter().filter(|rows| rows.table == table);
        rows.next().map(|rows| rows.rows)
    };
    assert_eq!(rows("pqauth_invitations"), Some(2));
    assert_eq!(rows("pqauth_invitation_roles"), Some(3));
    assert_eq!(store.purge_organization(org, None).await, Ok(true));
    // The same identifiers and the same token digest are free again.
    given_organization(store, 1, ada.id).await;
    assert_eq!(store.list_invitations(org, None, MANY).await, Ok(vec![]));
    Invitation::new(1, org, ada.id, 11).given(store).await;
    let found = store.find_invitation(org, invitation_id(1)).await.unwrap();
    assert_eq!(found.unwrap().roles, [MEMBER]);
    assert!(is_open(store, invitation_id(3), 11).await);
}

/// STO-14, STO-19: the purge of a user deletes no invitation, because `inviter_id` becomes empty.
pub async fn sto_19_the_purge_plan_of_a_user_has_no_invitation<S: InvitationFixture>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let org = given_organization(store, 1, ada.id).await;
    case.insert_member(org, bob.id, &[OWNER], at(1)).await;
    Invitation::new(1, org, bob.id, 3).given(store).await;
    assert_eq!(store.delete_user(bob.id, at(2)).await, Ok(true));
    let plan = store.count_purge(bob.id).await.unwrap().unwrap();
    for table in ["pqauth_invitations", "pqauth_invitation_roles"] {
        let mut rows = plan.iter().filter(|rows| rows.table == table);
        assert_eq!(rows.next().map(|rows| rows.rows), Some(0), "{table}");
    }
}
