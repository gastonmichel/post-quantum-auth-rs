//! The cases of `OrganizationStore` (ORG-1, ORG-2, ORG-4).

use pqauth_core::ports::BoxFuture;
use pqauth_core::session::SessionStore as _;
use pqauth_core::store::StoreError;
use pqauth_core::user::{TableRows, UserStore as _};
use pqauth_organizations::store::{
    Authority, Created, MemberPosition, MemberUpdate, OWNER, OrganizationChanges,
    OrganizationStore, StoredMember, StoredOrganization, Written,
};
use pqauth_types::{OrganizationId, PrincipalId, PrincipalKind, Timestamp, UserId};

use super::ConformanceStore;
use super::fixtures::{at, given_session, given_user, session_id, user_id};
use super::join::join_all;

/// The rows that no repository function writes in this version: a person becomes a member only
/// with an invitation (ORG-3).
pub trait OrganizationFixture: ConformanceStore<Store: OrganizationStore> {
    /// Writes a membership with the roles `roles`. It increases `owner_count` for the role
    /// [`OWNER`].
    fn insert_member<'a>(
        &'a self,
        organization: OrganizationId,
        user: UserId,
        roles: &'a [&'a str],
        at: Timestamp,
    ) -> BoxFuture<'a, ()>;

    /// Reads the column `owner_count`, also of a deleted organization.
    fn owner_count(&self, organization: OrganizationId) -> BoxFuture<'_, Option<u64>>;
}

/// The name of each case that uses the organizations feature (ORG-1, STO-2).
pub const ORGANIZATIONS_CASES: &[&str] = &[
    "org_1_create_organization_then_each_find_gives_the_same_organization",
    "org_1_an_organization_with_no_logo_reads_back_with_none",
    "org_4_create_organization_refuses_a_slug_that_exists",
    "org_4_create_organization_stops_at_the_maximum_count_of_active_organizations",
    "org_4_concurrent_creations_do_not_pass_the_maximum_count",
    "org_4_concurrent_creations_with_one_slug_give_one_organization",
    "sto_19_create_organization_refuses_a_deleted_and_an_unknown_user",
    "org_1_a_user_who_is_not_a_member_finds_no_organization",
    "api_8_list_organizations_gives_the_pages_in_sequence",
    "api_8_list_members_gives_each_member_one_time_with_equal_times",
    "org_1_the_list_and_the_count_do_not_have_a_deleted_user",
    "org_1_list_owners_gives_only_the_active_owners",
    "org_1_update_organization_writes_only_the_given_fields",
    "org_4_update_organization_refuses_a_slug_that_exists",
    "org_4_update_organization_refuses_a_caller_with_different_roles",
    "org_4_update_member_replaces_the_roles",
    "org_4_update_member_removes_the_member",
    "org_4_update_member_refuses_roles_that_changed_after_the_read",
    "org_4_update_member_compares_each_role_and_not_the_joined_names",
    "org_4_update_member_changes_a_member_with_no_role",
    "org_4_restore_organization_examines_only_its_own_owners",
    "org_4_update_member_refuses_a_deleted_caller_member_and_organization",
    "org_4_the_last_owner_cannot_lose_the_role_or_leave",
    "org_4_two_demotions_at_the_same_time_leave_one_owner",
    "org_4_a_demotion_and_a_leave_at_the_same_time_leave_one_owner",
    "org_4_a_leave_and_the_deletion_of_the_other_owner_leave_one_owner",
    "org_4_the_deletions_of_two_owners_at_the_same_time_leave_one_owner",
    "org_4_delete_user_refuses_the_last_owner_and_writes_nothing",
    "org_4_a_deleted_organization_does_not_stop_the_deletion_of_its_owner",
    "org_4_the_deletion_the_restore_and_the_purge_of_a_user_change_the_count_one_time",
    "sto_19_delete_organization_hides_it_and_restore_shows_it_again",
    "sto_19_delete_organization_with_a_caller_examines_the_roles",
    "sto_19_count_organization_purge_counts_each_table_of_a_deleted_organization",
    "sto_19_purge_organization_deletes_only_a_deleted_organization_and_its_rows",
    "sto_9_list_deleted_organizations_gives_batches_in_sequence",
    "org_2_only_a_member_can_set_the_organization_of_a_session",
    "org_2_the_organization_of_a_session_is_gone_while_the_membership_is_not_active",
    "sto_14_deleting_the_user_deletes_the_memberships",
    "sto_19_count_purge_counts_the_memberships_of_the_user",
];

const ADMIN: &str = "admin";
const MEMBER: &str = "member";
const MANY: u32 = 100;

/// An identifier that no user of the fixtures has. The two kinds have one table of principals.
fn organization_id(n: u8) -> OrganizationId {
    OrganizationId::new(at(0), [100 + n; 10]).unwrap()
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

/// Writes the organization `n` with the owner `owner`.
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

/// A change by `caller` with the roles `by` of the member `member` with the roles `from`.
/// `to` has the new roles, or `None` to remove the member.
struct Change {
    caller: (UserId, Vec<String>),
    member: (UserId, Vec<String>),
    to: Option<Vec<String>>,
}

impl Change {
    fn new(caller: (UserId, &[&str]), member: (UserId, &[&str]), to: Option<&[&str]>) -> Self {
        Self {
            caller: (caller.0, roles(caller.1)),
            member: (member.0, roles(member.1)),
            to: to.map(roles),
        }
    }

    /// The member `user` with the roles `from` leaves.
    fn leave(user: UserId, from: &[&str]) -> Self {
        Self::new((user, from), (user, from), None)
    }

    async fn write<S: OrganizationStore>(
        &self,
        store: &S,
        organization: OrganizationId,
    ) -> Result<Written, StoreError> {
        let update = MemberUpdate {
            organization,
            authority: Authority {
                caller: self.caller.0,
                roles: &self.caller.1,
            },
            member: self.member.0,
            roles: &self.member.1,
            new_roles: self.to.as_deref(),
        };
        store.update_member(&update).await
    }
}

async fn roles_of<S: OrganizationStore>(
    store: &S,
    organization: OrganizationId,
    user: UserId,
) -> Option<Vec<String>> {
    let member = store.find_member(organization, user).await.unwrap();
    member.map(|member| member.roles)
}

/// Makes sure that the count of the owners is the count of the rows, and that it is not zero.
async fn assert_one_owner<S: OrganizationFixture>(case: &S, organization: OrganizationId) {
    let owners = case.store().list_owners(organization).await.unwrap();
    assert_eq!(owners.len(), 1);
    assert_eq!(case.owner_count(organization).await, Some(1));
}

/// ORG-1, STO-20: the find and the list give the organization that the caller wrote. The
/// principal has the kind `organization`, and the creator has the role owner.
pub async fn org_1_create_organization_then_each_find_gives_the_same_organization<
    S: OrganizationFixture,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let id = given_organization(store, 1, ada.id).await;
    let found = store.find_membership(id, ada.id).await.unwrap().unwrap();
    assert_eq!(found.organization, organization(1));
    assert_eq!(found.roles, [OWNER]);
    let list = store.list_organizations(ada.id, None, MANY).await;
    assert_eq!(list, Ok(vec![found]));
    let member = StoredMember {
        user_id: ada.id,
        name: ada.name.clone(),
        email: ada.email.clone(),
        roles: roles(&[OWNER]),
        created_at: at(1),
    };
    let found = store.find_member(id, ada.id).await;
    assert_eq!(found, Ok(Some(member.clone())));
    assert_eq!(
        store.list_members(id, None, MANY).await,
        Ok(vec![member.clone()])
    );
    assert_eq!(store.count_members(id).await, Ok(1));
    assert_eq!(case.owner_count(id).await, Some(1));
    let kind = case.principal_kind(PrincipalId::from(id)).await;
    assert_eq!(kind, Some(PrincipalKind::ORGANIZATION));
    assert_eq!(store.organization_is_active(id).await, Ok(true));
    let unknown = organization_id(9);
    assert_eq!(store.organization_is_active(unknown).await, Ok(false));
    assert_eq!(store.slug_exists("organization-1").await, Ok(true));
    assert_eq!(store.slug_exists("organization-2").await, Ok(false));
}

/// STO-18: the address of the logo can be null.
pub async fn org_1_an_organization_with_no_logo_reads_back_with_none<S: OrganizationFixture>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bare = StoredOrganization {
        logo_url: None,
        ..organization(1)
    };
    let written = store.create_organization(&bare, ada.id, MANY).await;
    assert_eq!(written, Ok(Created::Done));
    let found = store.find_membership(bare.id, ada.id).await.unwrap();
    assert_eq!(found.unwrap().organization, bare);
}

/// ORG-4: the slug is unique. The slug of a deleted organization stays reserved until the purge.
pub async fn org_4_create_organization_refuses_a_slug_that_exists<S: OrganizationFixture>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let first = given_organization(store, 1, ada.id).await;
    let same_slug = StoredOrganization {
        slug: organization(1).slug,
        ..organization(2)
    };
    let create = async || store.create_organization(&same_slug, ada.id, MANY).await;
    assert_eq!(create().await, Ok(Created::SlugTaken));
    let deleted = store.delete_organization(first, None, at(5)).await;
    assert_eq!(deleted, Ok(Written::Done));
    assert_eq!(store.slug_exists(&same_slug.slug).await, Ok(true));
    assert_eq!(create().await, Ok(Created::SlugTaken));
    // The refused batch wrote no principal.
    let kind = case.principal_kind(PrincipalId::from(same_slug.id)).await;
    assert_eq!(kind, None);
    assert_eq!(store.purge_organization(first, None).await, Ok(true));
    assert_eq!(store.slug_exists(&same_slug.slug).await, Ok(false));
    assert_eq!(create().await, Ok(Created::Done));
}

/// ORG-4: the count has the active organizations where the user has the role owner.
pub async fn org_4_create_organization_stops_at_the_maximum_count_of_active_organizations<
    S: OrganizationFixture,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let first = given_organization(store, 1, ada.id).await;
    let other = given_organization(store, 2, bob.id).await;
    case.insert_member(other, ada.id, &[ADMIN], at(2)).await;
    let create = async |n| {
        let row = organization(n);
        store.create_organization(&row, ada.id, 2).await
    };
    // The role admin in an organization does not count.
    assert_eq!(create(3).await, Ok(Created::Done));
    assert_eq!(create(4).await, Ok(Created::MaximumOwned));
    let kind = case
        .principal_kind(PrincipalId::from(organization_id(4)))
        .await;
    assert_eq!(kind, None);
    let deleted = store.delete_organization(first, None, at(5)).await;
    assert_eq!(deleted, Ok(Written::Done));
    assert_eq!(create(4).await, Ok(Created::Done));
    assert_eq!(create(5).await, Ok(Created::MaximumOwned));
}

/// ORG-4, STO-3: the batch locks the user. Thus creations at the same time do not pass the
/// maximum count.
pub async fn org_4_concurrent_creations_do_not_pass_the_maximum_count<S: OrganizationFixture>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let rows: Vec<_> = (1..=4).map(organization).collect();
    let creations = rows
        .iter()
        .map(|row| store.create_organization(row, ada.id, 2))
        .collect();
    let written = join_all(creations).await;
    let done = written.iter().filter(|r| **r == Ok(Created::Done)).count();
    assert_eq!(done, 2, "{written:?}");
    let list = store.list_organizations(ada.id, None, MANY).await.unwrap();
    assert_eq!(list.len(), 2);
}

/// ORG-4: the unique slug stops one of two creations at the same time.
pub async fn org_4_concurrent_creations_with_one_slug_give_one_organization<
    S: OrganizationFixture,
>(
    case: S,
) {
    let store = case.store();
    let mut users = Vec::new();
    for n in 1..=3 {
        users.push(given_user(store, n).await.id);
    }
    let rows: Vec<_> = (1..=3)
        .map(|n| StoredOrganization {
            slug: String::from("one"),
            ..organization(n)
        })
        .collect();
    let creations = rows
        .iter()
        .zip(&users)
        .map(|(row, user)| store.create_organization(row, *user, MANY))
        .collect();
    let mut written = join_all(creations).await;
    written.sort_by_key(|result| *result != Ok(Created::Done));
    let taken = Ok(Created::SlugTaken);
    assert_eq!(written, [Ok(Created::Done), taken, taken]);
}

/// STO-19: a deleted user and an unknown user cannot own an organization.
pub async fn sto_19_create_organization_refuses_a_deleted_and_an_unknown_user<
    S: OrganizationFixture,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    assert_eq!(store.delete_user(ada.id, at(1)).await, Ok(true));
    let row = organization(1);
    for user in [ada.id, user_id(9)] {
        let written = store.create_organization(&row, user, MANY).await;
        assert_eq!(written, Err(StoreError::Deleted));
    }
    assert_eq!(store.slug_exists(&row.slug).await, Ok(false));
    let kind = case.principal_kind(PrincipalId::from(row.id)).await;
    assert_eq!(kind, None);
}

/// ORG-1: an organization of other persons and an unknown organization give the same answer.
pub async fn org_1_a_user_who_is_not_a_member_finds_no_organization<S: OrganizationFixture>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let id = given_organization(store, 1, ada.id).await;
    for organization in [id, organization_id(9)] {
        let found = store.find_membership(organization, bob.id).await;
        assert_eq!(found, Ok(None));
        assert_eq!(store.find_member(organization, bob.id).await, Ok(None));
    }
    let list = store.list_organizations(bob.id, None, MANY).await;
    assert_eq!(list, Ok(Vec::new()));
}

/// API-8: each page starts after the last identifier of the page before it.
pub async fn api_8_list_organizations_gives_the_pages_in_sequence<S: OrganizationFixture>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    for n in [3, 1, 2] {
        let id = given_organization(store, n, bob.id).await;
        let names: &[&str] = if n == 1 { &[MEMBER, ADMIN] } else { &[MEMBER] };
        case.insert_member(id, ada.id, names, at(0)).await;
    }
    let page = async |after, limit| {
        let list = store.list_organizations(ada.id, after, limit).await;
        let list = list.unwrap().into_iter();
        list.map(|row| (row.organization.id, row.roles))
            .collect::<Vec<_>>()
    };
    let [first, second, third] = [1, 2, 3].map(organization_id);
    let expected = [
        (first, roles(&[ADMIN, MEMBER])),
        (second, roles(&[MEMBER])),
        (third, roles(&[MEMBER])),
    ];
    assert_eq!(page(None, MANY).await, expected);
    // The limit counts the organizations, and not the rows of the roles.
    assert_eq!(page(None, 2).await, expected[..2]);
    assert_eq!(page(Some(second), 2).await, expected[2..]);
    assert_eq!(page(Some(third), 2).await, []);
}

/// API-8: the members of one time have the sequence of their identifiers. Thus a cursor does not
/// omit a member and does not repeat one.
pub async fn api_8_list_members_gives_each_member_one_time_with_equal_times<
    S: OrganizationFixture,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 9).await;
    let id = given_organization(store, 1, ada.id).await;
    for (n, time) in [(4, 2), (2, 2), (3, 2), (1, 3)] {
        let user = given_user(store, n).await;
        let names = [MEMBER, ADMIN];
        case.insert_member(id, user.id, &names, at(time)).await;
    }
    let expected = [9, 2, 3, 4, 1].map(user_id);
    let all = store.list_members(id, None, MANY).await.unwrap();
    let ids: Vec<_> = all.iter().map(|member| member.user_id).collect();
    assert_eq!(ids, expected);
    assert_eq!(all[1].roles, [ADMIN, MEMBER]);
    for limit in 1..=3 {
        let mut pages = Vec::new();
        let mut after = None;
        loop {
            let page = store.list_members(id, after, limit).await.unwrap();
            assert!(page.len() <= usize::try_from(limit).unwrap());
            let Some(last) = page.last() else { break };
            after = Some(MemberPosition {
                created_at: last.created_at,
                user_id: last.user_id,
            });
            pages.extend(page);
        }
        assert_eq!(pages, all, "limit {limit}");
    }
}

/// ORG-1: the list, the count and the find do not show a deleted user. A restore shows the
/// member again.
pub async fn org_1_the_list_and_the_count_do_not_have_a_deleted_user<S: OrganizationFixture>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let id = given_organization(store, 1, ada.id).await;
    case.insert_member(id, bob.id, &[MEMBER], at(2)).await;
    assert_eq!(store.count_members(id).await, Ok(2));
    assert_eq!(store.delete_user(bob.id, at(3)).await, Ok(true));
    assert_eq!(store.count_members(id).await, Ok(1));
    let list = store.list_members(id, None, MANY).await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].user_id, ada.id);
    assert_eq!(store.find_member(id, bob.id).await, Ok(None));
    assert_eq!(store.find_membership(id, bob.id).await, Ok(None));
    let list = store.list_organizations(bob.id, None, MANY).await;
    assert_eq!(list, Ok(Vec::new()));
    assert_eq!(store.restore_user(bob.id).await, Ok(true));
    assert_eq!(store.count_members(id).await, Ok(2));
    assert_eq!(roles_of(store, id, bob.id).await, Some(roles(&[MEMBER])));
}

/// AKY-3: the owners are the recipients of a notice.
pub async fn org_1_list_owners_gives_only_the_active_owners<S: OrganizationFixture>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let eve = given_user(store, 3).await;
    let id = given_organization(store, 1, bob.id).await;
    case.insert_member(id, ada.id, &[ADMIN, OWNER], at(2)).await;
    case.insert_member(id, eve.id, &[ADMIN], at(2)).await;
    let owners = store.list_owners(id).await;
    assert_eq!(owners, Ok(vec![ada.clone(), bob.clone()]));
    assert_eq!(store.delete_user(ada.id, at(3)).await, Ok(true));
    assert_eq!(store.list_owners(id).await, Ok(vec![bob]));
    let deleted = store.delete_organization(id, None, at(4)).await;
    assert_eq!(deleted, Ok(Written::Done));
    assert_eq!(store.list_owners(id).await, Ok(Vec::new()));
}

/// ORG-1: a change writes only its fields and the time of the change.
pub async fn org_1_update_organization_writes_only_the_given_fields<S: OrganizationFixture>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let id = given_organization(store, 1, ada.id).await;
    given_organization(store, 2, ada.id).await;
    let owner = roles(&[OWNER]);
    let update = async |changes: OrganizationChanges, time| {
        let authority = Authority {
            caller: ada.id,
            roles: &owner,
        };
        let written = store
            .update_organization(id, authority, &changes, at(time))
            .await;
        assert_eq!(written, Ok(Written::Done));
        let found = store.find_membership(id, ada.id).await.unwrap();
        found.unwrap().organization
    };
    let mut expected = organization(1);
    expected.name = String::from("New");
    expected.updated_at = at(10);
    let changes = OrganizationChanges {
        name: Some(expected.name.clone()),
        ..OrganizationChanges::default()
    };
    assert_eq!(update(changes, 10).await, expected);
    expected.slug = String::from("new");
    expected.updated_at = at(11);
    let changes = OrganizationChanges {
        slug: Some(expected.slug.clone()),
        ..OrganizationChanges::default()
    };
    assert_eq!(update(changes, 11).await, expected);
    expected.logo_url = None;
    expected.updated_at = at(12);
    let changes = OrganizationChanges {
        logo_url: Some(None),
        ..OrganizationChanges::default()
    };
    assert_eq!(update(changes, 12).await, expected);
    let other = store.find_membership(organization_id(2), ada.id).await;
    assert_eq!(other.unwrap().unwrap().organization, organization(2));
}

/// ORG-4: a change cannot use the slug of a different organization, also of a deleted one.
pub async fn org_4_update_organization_refuses_a_slug_that_exists<S: OrganizationFixture>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let id = given_organization(store, 1, ada.id).await;
    let other = given_organization(store, 2, ada.id).await;
    let owner = roles(&[OWNER]);
    let authority = Authority {
        caller: ada.id,
        roles: &owner,
    };
    let slug = |text: &str| OrganizationChanges {
        name: Some(String::from("New")),
        slug: Some(text.to_owned()),
        logo_url: None,
    };
    let taken = slug("organization-2");
    let update = async |changes| {
        store
            .update_organization(id, authority, changes, at(10))
            .await
    };
    assert_eq!(update(&taken).await, Ok(Written::SlugTaken));
    let deleted = store.delete_organization(other, None, at(5)).await;
    assert_eq!(deleted, Ok(Written::Done));
    assert_eq!(update(&taken).await, Ok(Written::SlugTaken));
    let found = store.find_membership(id, ada.id).await.unwrap().unwrap();
    assert_eq!(found.organization, organization(1));
    // The slug of the same organization is not a conflict.
    assert_eq!(update(&slug("organization-1")).await, Ok(Written::Done));
}

/// ORG-4: the batch compares the roles of the caller with the roles that the feature read.
pub async fn org_4_update_organization_refuses_a_caller_with_different_roles<
    S: OrganizationFixture,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let eve = given_user(store, 3).await;
    let id = given_organization(store, 1, ada.id).await;
    case.insert_member(id, bob.id, &[MEMBER], at(2)).await;
    let changes = OrganizationChanges {
        name: Some(String::from("New")),
        ..OrganizationChanges::default()
    };
    let update = async |organization, caller, names: &[&str]| {
        let names = roles(names);
        let authority = Authority {
            caller,
            roles: &names,
        };
        store
            .update_organization(organization, authority, &changes, at(10))
            .await
    };
    let stale = Ok(Written::Stale);
    assert_eq!(update(id, bob.id, &[ADMIN]).await, stale);
    assert_eq!(update(id, bob.id, &[ADMIN, MEMBER]).await, stale);
    assert_eq!(update(id, ada.id, &[]).await, stale);
    assert_eq!(update(id, eve.id, &[]).await, stale);
    assert_eq!(update(organization_id(9), ada.id, &[OWNER]).await, stale);
    let deleted = store.delete_organization(id, None, at(5)).await;
    assert_eq!(deleted, Ok(Written::Done));
    assert_eq!(update(id, ada.id, &[OWNER]).await, stale);
    assert_eq!(store.restore_organization(id).await, Ok(true));
    let found = store.find_membership(id, ada.id).await.unwrap().unwrap();
    assert_eq!(found.organization, organization(1));
}

/// ORG-4: the new roles replace the roles, and the count follows the role owner.
pub async fn org_4_update_member_replaces_the_roles<S: OrganizationFixture>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let id = given_organization(store, 1, ada.id).await;
    case.insert_member(id, bob.id, &[MEMBER], at(2)).await;
    let mut from: &[&str] = &[MEMBER];
    let steps: [(&[&str], u64); 5] = [
        (&[ADMIN, MEMBER], 1),
        (&[ADMIN, OWNER], 2),
        (&[MEMBER, OWNER], 2),
        (&[OWNER], 2),
        (&[MEMBER], 1),
    ];
    for (to, owners) in steps {
        let change = Change::new((ada.id, &[OWNER]), (bob.id, from), Some(to));
        assert_eq!(change.write(store, id).await, Ok(Written::Done));
        assert_eq!(roles_of(store, id, bob.id).await, Some(roles(to)));
        assert_eq!(case.owner_count(id).await, Some(owners), "{to:?}");
        from = to;
    }
    let member = store.find_member(id, bob.id).await.unwrap().unwrap();
    assert_eq!(member.created_at, at(2));
    assert_eq!(roles_of(store, id, ada.id).await, Some(roles(&[OWNER])));
}

/// ORG-4: the remove deletes the membership and its roles.
pub async fn org_4_update_member_removes_the_member<S: OrganizationFixture>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let id = given_organization(store, 1, ada.id).await;
    case.insert_member(id, bob.id, &[MEMBER, OWNER], at(2))
        .await;
    assert_eq!(case.owner_count(id).await, Some(2));
    let remove = Change::new((ada.id, &[OWNER]), (bob.id, &[MEMBER, OWNER]), None);
    assert_eq!(remove.write(store, id).await, Ok(Written::Done));
    assert_eq!(store.find_member(id, bob.id).await, Ok(None));
    assert_eq!(store.count_members(id).await, Ok(1));
    assert_eq!(case.owner_count(id).await, Some(1));
    assert_eq!(remove.write(store, id).await, Ok(Written::Stale));
    // The roles do not come back with a new membership.
    case.insert_member(id, bob.id, &[], at(3)).await;
    assert_eq!(roles_of(store, id, bob.id).await, Some(Vec::new()));
}

/// ORG-4: the batch writes nothing if the roles of the caller or of the member are not the
/// roles that the feature read.
pub async fn org_4_update_member_refuses_roles_that_changed_after_the_read<
    S: OrganizationFixture,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let eve = given_user(store, 3).await;
    let id = given_organization(store, 1, ada.id).await;
    case.insert_member(id, bob.id, &[MEMBER], at(2)).await;
    case.insert_member(id, eve.id, &[MEMBER], at(2)).await;
    let to: Option<&[&str]> = Some(&[ADMIN]);
    for change in [
        // The caller lost the role admin after the read.
        Change::new((bob.id, &[ADMIN, MEMBER]), (eve.id, &[MEMBER]), to),
        Change::new((bob.id, &[ADMIN, MEMBER]), (eve.id, &[MEMBER]), None),
        // The member got a different role after the read.
        Change::new((ada.id, &[OWNER]), (eve.id, &[ADMIN]), to),
        Change::new((ada.id, &[OWNER]), (eve.id, &[]), None),
        // The caller or the member is not a member.
        Change::new((user_id(9), &[OWNER]), (eve.id, &[MEMBER]), to),
        Change::new((ada.id, &[OWNER]), (user_id(9), &[]), to),
        Change::new((ada.id, &[OWNER]), (user_id(9), &[]), None),
    ] {
        assert_eq!(change.write(store, id).await, Ok(Written::Stale));
    }
    let member = Some(roles(&[MEMBER]));
    assert_eq!(roles_of(store, id, bob.id).await, member);
    assert_eq!(roles_of(store, id, eve.id).await, member);
    assert_eq!(case.owner_count(id).await, Some(1));
}

/// ORG-4: the comparison of the roles has no mark between two names that a name can also have.
pub async fn org_4_update_member_compares_each_role_and_not_the_joined_names<
    S: OrganizationFixture,
>(
    case: S,
) {
    const JOINED: &str = "admin,member";
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let eve = given_user(store, 3).await;
    let id = given_organization(store, 1, ada.id).await;
    case.insert_member(id, bob.id, &[JOINED], at(2)).await;
    case.insert_member(id, eve.id, &[MEMBER, ADMIN], at(2))
        .await;
    let to: Option<&[&str]> = Some(&[MEMBER]);
    for (user, different, same) in [
        (bob.id, &[ADMIN, MEMBER][..], &[JOINED][..]),
        (eve.id, &[JOINED], &[ADMIN, MEMBER]),
    ] {
        let change = Change::new((ada.id, &[OWNER]), (user, different), to);
        assert_eq!(change.write(store, id).await, Ok(Written::Stale));
        let change = Change::new((ada.id, &[OWNER]), (user, same), to);
        assert_eq!(change.write(store, id).await, Ok(Written::Done));
        assert_eq!(roles_of(store, id, user).await, Some(roles(&[MEMBER])));
    }
}

/// ORG-4: a member can have no role. This is different from a person who is not a member.
pub async fn org_4_update_member_changes_a_member_with_no_role<S: OrganizationFixture>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let id = given_organization(store, 1, ada.id).await;
    case.insert_member(id, bob.id, &[], at(2)).await;
    let change = Change::new((ada.id, &[OWNER]), (bob.id, &[]), Some(&[MEMBER]));
    assert_eq!(change.write(store, id).await, Ok(Written::Done));
    assert_eq!(roles_of(store, id, bob.id).await, Some(roles(&[MEMBER])));
}

/// ORG-4: an owner of a different organization does not permit the restore.
pub async fn org_4_restore_organization_examines_only_its_own_owners<S: OrganizationFixture>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let id = given_organization(store, 1, ada.id).await;
    given_organization(store, 2, bob.id).await;
    let deleted = store.delete_organization(id, None, at(3)).await;
    assert_eq!(deleted, Ok(Written::Done));
    assert_eq!(store.delete_user(ada.id, at(4)).await, Ok(true));
    let restored = store.restore_organization(id).await;
    assert_eq!(restored, Err(StoreError::LastOwner));
    assert_eq!(store.organization_is_active(id).await, Ok(false));
}

/// ORG-4, STO-19: a deleted caller, a deleted member and a deleted organization give no change.
pub async fn org_4_update_member_refuses_a_deleted_caller_member_and_organization<
    S: OrganizationFixture,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let id = given_organization(store, 1, ada.id).await;
    case.insert_member(id, bob.id, &[OWNER], at(2)).await;
    assert_eq!(store.delete_user(bob.id, at(3)).await, Ok(true));
    let to: Option<&[&str]> = Some(&[MEMBER, OWNER]);
    let by_deleted = Change::new((bob.id, &[OWNER]), (ada.id, &[OWNER]), to);
    let of_deleted = Change::new((ada.id, &[OWNER]), (bob.id, &[OWNER]), to);
    let leave = Change::leave(bob.id, &[OWNER]);
    for change in [&by_deleted, &of_deleted, &leave] {
        assert_eq!(change.write(store, id).await, Ok(Written::Stale));
    }
    assert_eq!(store.restore_user(bob.id).await, Ok(true));
    let deleted = store.delete_organization(id, None, at(4)).await;
    assert_eq!(deleted, Ok(Written::Done));
    for change in [&by_deleted, &of_deleted, &leave] {
        assert_eq!(change.write(store, id).await, Ok(Written::Stale));
    }
    assert_eq!(case.owner_count(id).await, Some(2));
}

/// ORG-4: the conditional write refuses the change of the last owner. A change that keeps the
/// role owner is correct.
pub async fn org_4_the_last_owner_cannot_lose_the_role_or_leave<S: OrganizationFixture>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let id = given_organization(store, 1, ada.id).await;
    case.insert_member(id, bob.id, &[ADMIN], at(2)).await;
    let last = Ok(Written::LastOwner);
    let demote = Change::new((ada.id, &[OWNER]), (ada.id, &[OWNER]), Some(&[ADMIN]));
    assert_eq!(demote.write(store, id).await, last);
    let leave = Change::leave(ada.id, &[OWNER]);
    assert_eq!(leave.write(store, id).await, last);
    assert_eq!(roles_of(store, id, ada.id).await, Some(roles(&[OWNER])));
    assert_eq!(case.owner_count(id).await, Some(1));
    let keep = Change::new(
        (ada.id, &[OWNER]),
        (ada.id, &[OWNER]),
        Some(&[ADMIN, OWNER]),
    );
    assert_eq!(keep.write(store, id).await, Ok(Written::Done));
}

/// Writes an organization with the two owners 1 and 2.
async fn given_two_owners<S: OrganizationFixture>(case: &S) -> (OrganizationId, UserId, UserId) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let id = given_organization(store, 1, ada.id).await;
    case.insert_member(id, bob.id, &[OWNER], at(2)).await;
    (id, ada.id, bob.id)
}

/// ORG-4: two owners who demote each other at the same time leave one owner.
pub async fn org_4_two_demotions_at_the_same_time_leave_one_owner<S: OrganizationFixture>(case: S) {
    let (id, ada, bob) = given_two_owners(&case).await;
    let to: Option<&[&str]> = Some(&[MEMBER]);
    let first = Change::new((ada, &[OWNER]), (bob, &[OWNER]), to);
    let second = Change::new((bob, &[OWNER]), (ada, &[OWNER]), to);
    let store = case.store();
    let written = join_all(vec![first.write(store, id), second.write(store, id)]).await;
    let done = written.iter().filter(|r| **r == Ok(Written::Done)).count();
    assert_eq!(done, 1, "{written:?}");
    assert_one_owner(&case, id).await;
}

/// ORG-4: an owner who demotes the role of that same owner and an owner who leaves, at the same
/// time.
pub async fn org_4_a_demotion_and_a_leave_at_the_same_time_leave_one_owner<
    S: OrganizationFixture,
>(
    case: S,
) {
    let (id, ada, bob) = given_two_owners(&case).await;
    let demote = Change::new((ada, &[OWNER]), (ada, &[OWNER]), Some(&[MEMBER]));
    let leave = Change::leave(bob, &[OWNER]);
    let store = case.store();
    let mut written = join_all(vec![demote.write(store, id), leave.write(store, id)]).await;
    written.sort_by_key(|result| *result != Ok(Written::Done));
    assert_eq!(written, [Ok(Written::Done), Ok(Written::LastOwner)]);
    assert_one_owner(&case, id).await;
}

/// ORG-4: an owner who leaves, and the deletion of the other owner at the same time.
pub async fn org_4_a_leave_and_the_deletion_of_the_other_owner_leave_one_owner<
    S: OrganizationFixture,
>(
    case: S,
) {
    let (id, ada, bob) = given_two_owners(&case).await;
    let leave = Change::leave(bob, &[OWNER]);
    let store = case.store();
    let left = async { leave.write(store, id).await == Ok(Written::Done) };
    let deleted = async { store.delete_user(ada, at(5)).await == Ok(true) };
    let done: Vec<BoxFuture<'_, bool>> = vec![Box::pin(left), Box::pin(deleted)];
    let done = join_all(done).await;
    assert_ne!(done[0], done[1], "{done:?}");
    assert_one_owner(&case, id).await;
}

/// ORG-4: the deletions of the two owners at the same time.
pub async fn org_4_the_deletions_of_two_owners_at_the_same_time_leave_one_owner<
    S: OrganizationFixture,
>(
    case: S,
) {
    let (id, ada, bob) = given_two_owners(&case).await;
    let store = case.store();
    let deletions = vec![store.delete_user(ada, at(5)), store.delete_user(bob, at(5))];
    let mut written = join_all(deletions).await;
    written.sort_by_key(|result| *result != Ok(true));
    assert_eq!(written, [Ok(true), Err(StoreError::LastOwner)]);
    assert_one_owner(&case, id).await;
}

/// ORG-4: the last owner of an active organization cannot be deleted. The session of the user
/// stays, because the batch writes nothing.
pub async fn org_4_delete_user_refuses_the_last_owner_and_writes_nothing<S: OrganizationFixture>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let first = given_organization(store, 1, ada.id).await;
    let second = given_organization(store, 2, ada.id).await;
    case.insert_member(first, bob.id, &[OWNER], at(2)).await;
    given_session(store, 1, ada.id).await;
    let refused = store.delete_user(ada.id, at(5)).await;
    assert_eq!(refused, Err(StoreError::LastOwner));
    assert_eq!(store.find_user(ada.id).await, Ok(Some(ada.clone())));
    assert_eq!(store.list_sessions(ada.id, at(1)).await.unwrap().len(), 1);
    // The count of the first organization did not change.
    assert_eq!(case.owner_count(first).await, Some(2));
    assert_eq!(case.owner_count(second).await, Some(1));
    case.insert_member(second, bob.id, &[OWNER], at(2)).await;
    assert_eq!(store.delete_user(ada.id, at(5)).await, Ok(true));
    assert_eq!(case.owner_count(first).await, Some(1));
    assert_eq!(case.owner_count(second).await, Some(1));
}

/// ORG-4: a deleted organization does not stop the deletion of its owner. It cannot come back
/// with no owner.
pub async fn org_4_a_deleted_organization_does_not_stop_the_deletion_of_its_owner<
    S: OrganizationFixture,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let id = given_organization(store, 1, ada.id).await;
    let deleted = store.delete_organization(id, None, at(4)).await;
    assert_eq!(deleted, Ok(Written::Done));
    assert_eq!(store.delete_user(ada.id, at(5)).await, Ok(true));
    assert_eq!(case.owner_count(id).await, Some(0));
    let refused = store.restore_organization(id).await;
    assert_eq!(refused, Err(StoreError::LastOwner));
    assert_eq!(store.organization_is_active(id).await, Ok(false));
    assert_eq!(store.restore_user(ada.id).await, Ok(true));
    assert_eq!(case.owner_count(id).await, Some(1));
    assert_eq!(store.restore_organization(id).await, Ok(true));
    let found = store.find_membership(id, ada.id).await.unwrap();
    assert_eq!(found.unwrap().roles, [OWNER]);
}

/// ORG-4: the deletion of an owner decreases the count, and the restore increases it. The purge
/// does not change it again. A member with no role owner has no effect.
pub async fn org_4_the_deletion_the_restore_and_the_purge_of_a_user_change_the_count_one_time<
    S: OrganizationFixture,
>(
    case: S,
) {
    let (id, ada, bob) = given_two_owners(&case).await;
    let store = case.store();
    let eve = given_user(store, 3).await;
    case.insert_member(id, eve.id, &[ADMIN], at(2)).await;
    assert_eq!(store.delete_user(eve.id, at(3)).await, Ok(true));
    assert_eq!(case.owner_count(id).await, Some(2));
    assert_eq!(store.restore_user(eve.id).await, Ok(true));
    assert_eq!(case.owner_count(id).await, Some(2));
    assert_eq!(store.delete_user(ada, at(3)).await, Ok(true));
    assert_eq!(case.owner_count(id).await, Some(1));
    assert_eq!(store.delete_user(ada, at(3)).await, Ok(false));
    assert_eq!(case.owner_count(id).await, Some(1));
    assert_eq!(store.restore_user(ada).await, Ok(true));
    assert_eq!(store.restore_user(ada).await, Ok(false));
    assert_eq!(case.owner_count(id).await, Some(2));
    assert_eq!(store.delete_user(ada, at(3)).await, Ok(true));
    assert_eq!(store.purge_user(ada).await, Ok(true));
    assert_eq!(case.owner_count(id).await, Some(1));
    let leave = Change::leave(bob, &[OWNER]);
    assert_eq!(leave.write(store, id).await, Ok(Written::LastOwner));
}

/// STO-19: no function gives a deleted organization. A restore gives it back with each member.
pub async fn sto_19_delete_organization_hides_it_and_restore_shows_it_again<
    S: OrganizationFixture,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let id = given_organization(store, 1, ada.id).await;
    let expected = store.find_membership(id, ada.id).await.unwrap().unwrap();
    assert_eq!(store.restore_organization(id).await, Ok(false));
    let delete = async |id| store.delete_organization(id, None, at(4)).await;
    assert_eq!(delete(id).await, Ok(Written::Done));
    assert_eq!(delete(id).await, Ok(Written::Stale));
    assert_eq!(delete(organization_id(9)).await, Ok(Written::Stale));
    assert_eq!(store.organization_is_active(id).await, Ok(false));
    assert_eq!(store.find_membership(id, ada.id).await, Ok(None));
    let list = store.list_organizations(ada.id, None, MANY).await;
    assert_eq!(list, Ok(Vec::new()));
    let members = store.list_members(id, None, MANY).await;
    assert_eq!(members, Ok(Vec::new()));
    assert_eq!(store.count_members(id).await, Ok(0));
    assert_eq!(store.find_member(id, ada.id).await, Ok(None));
    assert_eq!(store.restore_organization(id).await, Ok(true));
    assert_eq!(store.restore_organization(id).await, Ok(false));
    let restored = store.find_membership(id, ada.id).await;
    assert_eq!(restored, Ok(Some(expected)));
    let unknown = store.restore_organization(organization_id(9)).await;
    assert_eq!(unknown, Ok(false));
    // A user is a principal too, but it is not an organization.
    let user: OrganizationId = ada.id.to_string().parse().unwrap();
    assert_eq!(delete(user).await, Ok(Written::Stale));
    assert_eq!(store.find_user(ada.id).await, Ok(Some(ada)));
}

/// ORG-4: the deletion by a user examines the roles of the caller in the batch.
pub async fn sto_19_delete_organization_with_a_caller_examines_the_roles<S: OrganizationFixture>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let id = given_organization(store, 1, ada.id).await;
    case.insert_member(id, bob.id, &[MEMBER], at(2)).await;
    let delete = async |caller, names: &[&str]| {
        let names = roles(names);
        let authority = Authority {
            caller,
            roles: &names,
        };
        store.delete_organization(id, Some(authority), at(4)).await
    };
    assert_eq!(delete(bob.id, &[OWNER]).await, Ok(Written::Stale));
    assert_eq!(delete(user_id(9), &[]).await, Ok(Written::Stale));
    assert_eq!(store.organization_is_active(id).await, Ok(true));
    assert_eq!(delete(ada.id, &[OWNER]).await, Ok(Written::Done));
    assert_eq!(store.organization_is_active(id).await, Ok(false));
    assert_eq!(delete(ada.id, &[OWNER]).await, Ok(Written::Stale));
}

/// STO-19: the plan has the count of each table. An active organization has no plan.
pub async fn sto_19_count_organization_purge_counts_each_table_of_a_deleted_organization<
    S: OrganizationFixture,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let id = given_organization(store, 1, ada.id).await;
    let other = given_organization(store, 2, ada.id).await;
    case.insert_member(id, bob.id, &[ADMIN, MEMBER], at(2))
        .await;
    let session = given_session(store, 1, ada.id).await;
    let set = store.set_session_organization(session.id, id).await;
    assert_eq!(set, Ok(true));
    assert_eq!(store.count_organization_purge(id).await, Ok(None));
    for organization in [id, other] {
        let deleted = store.delete_organization(organization, None, at(4)).await;
        assert_eq!(deleted, Ok(Written::Done));
    }
    let plan = store.count_organization_purge(id).await.unwrap().unwrap();
    let expected = [
        ("pqauth_principals", 1),
        ("pqauth_organizations", 1),
        ("pqauth_memberships", 2),
        ("pqauth_membership_roles", 3),
        ("pqauth_session_organizations", 1),
        ("pqauth_invitations", 0),
        ("pqauth_invitation_roles", 0),
    ];
    let expected = expected.map(|(table, rows)| TableRows { table, rows });
    // A store with the feature of the API keys also counts its tables (STO-2, AKY-3).
    let keys = ["pqauth_api_keys", "pqauth_api_key_scopes"];
    let keys = keys.map(|table| TableRows { table, rows: 0 });
    let with_keys = [expected.as_slice(), &keys].concat();
    assert!(plan == expected || plan == with_keys, "{plan:?}");
    let unknown = store.count_organization_purge(organization_id(9)).await;
    assert_eq!(unknown, Ok(None));
}

/// STO-14, STO-19: the purge needs a deleted organization. The foreign keys delete its rows, and
/// the users stay.
pub async fn sto_19_purge_organization_deletes_only_a_deleted_organization_and_its_rows<
    S: OrganizationFixture,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let id = given_organization(store, 1, ada.id).await;
    let other = given_organization(store, 2, ada.id).await;
    let session = given_session(store, 1, ada.id).await;
    let set = store.set_session_organization(session.id, id).await;
    assert_eq!(set, Ok(true));
    assert_eq!(store.purge_organization(id, None).await, Ok(false));
    assert_eq!(store.purge_organization(id, Some(at(900))).await, Ok(false));
    let deleted = store.delete_organization(id, None, at(4)).await;
    assert_eq!(deleted, Ok(Written::Done));
    // The organization was deleted at 4, and not before it.
    assert_eq!(store.purge_organization(id, Some(at(4))).await, Ok(false));
    assert_eq!(store.purge_organization(id, Some(at(5))).await, Ok(true));
    assert_eq!(store.purge_organization(id, None).await, Ok(false));
    assert_eq!(case.principal_kind(PrincipalId::from(id)).await, None);
    assert_eq!(case.owner_count(id).await, None);
    assert_eq!(store.find_user(ada.id).await, Ok(Some(ada.clone())));
    // A new organization with the same identifier has only its own member.
    given_organization(store, 1, ada.id).await;
    assert_eq!(store.count_members(id).await, Ok(1));
    let preferred = store.find_session_organization(session.id).await;
    assert_eq!(preferred, Ok(None));
    assert_eq!(store.count_members(other).await, Ok(1));
}

/// STO-9: the maintenance call reads the deleted organizations in batches. A deleted user is not
/// in the list.
pub async fn sto_9_list_deleted_organizations_gives_batches_in_sequence<S: OrganizationFixture>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    for n in 1..=4 {
        given_organization(store, n, ada.id).await;
    }
    for (n, time) in [(3, 4), (1, 5), (2, 10)] {
        let deleted = store
            .delete_organization(organization_id(n), None, at(time))
            .await;
        assert_eq!(deleted, Ok(Written::Done));
    }
    assert_eq!(store.delete_user(bob.id, at(1)).await, Ok(true));
    let list = async |before, after, limit| {
        store
            .list_deleted_organizations(at(before), after, limit)
            .await
            .unwrap()
    };
    let [first, second, third] = [1, 2, 3].map(organization_id);
    assert_eq!(list(10, None, MANY).await, [first, third]);
    assert_eq!(list(11, None, 2).await, [first, second]);
    assert_eq!(list(11, Some(second), 2).await, [third]);
    assert_eq!(list(4, None, MANY).await, []);
}

/// ORG-2: the preferred organization of a session is an organization of its user.
pub async fn org_2_only_a_member_can_set_the_organization_of_a_session<S: OrganizationFixture>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let first = given_organization(store, 1, ada.id).await;
    let second = given_organization(store, 2, ada.id).await;
    let of_ada = given_session(store, 1, ada.id).await.id;
    let of_bob = given_session(store, 2, bob.id).await.id;
    let set = async |session, id| store.set_session_organization(session, id).await;
    let find = async |session| store.find_session_organization(session).await.unwrap();
    assert_eq!(find(of_ada).await, None);
    assert_eq!(set(of_bob, first).await, Ok(false));
    assert_eq!(set(of_ada, organization_id(9)).await, Ok(false));
    assert_eq!(set(session_id(9), first).await, Ok(false));
    assert_eq!(set(of_ada, first).await, Ok(true));
    assert_eq!(find(of_ada).await, Some(first));
    assert_eq!(find(of_bob).await, None);
    // A new value replaces the value. A refused change keeps it.
    assert_eq!(set(of_ada, second).await, Ok(true));
    assert_eq!(set(of_ada, organization_id(9)).await, Ok(false));
    assert_eq!(find(of_ada).await, Some(second));
    assert_eq!(store.clear_session_organization(of_ada).await, Ok(()));
    assert_eq!(store.clear_session_organization(of_ada).await, Ok(()));
    assert_eq!(find(of_ada).await, None);
    assert_eq!(set(of_ada, first).await, Ok(true));
    assert_eq!(store.delete_session(ada.id, of_ada).await, Ok(true));
    assert_eq!(find(of_ada).await, None);
}

/// ORG-2: the store gives the preferred organization only while the membership is active.
pub async fn org_2_the_organization_of_a_session_is_gone_while_the_membership_is_not_active<
    S: OrganizationFixture,
>(
    case: S,
) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let id = given_organization(store, 1, ada.id).await;
    case.insert_member(id, bob.id, &[MEMBER], at(2)).await;
    let session = given_session(store, 1, bob.id).await.id;
    let find = async || store.find_session_organization(session).await.unwrap();
    let set = store.set_session_organization(session, id).await;
    assert_eq!(set, Ok(true));
    let deleted = store.delete_organization(id, None, at(4)).await;
    assert_eq!(deleted, Ok(Written::Done));
    assert_eq!(find().await, None);
    let set = store.set_session_organization(session, id).await;
    assert_eq!(set, Ok(false));
    assert_eq!(store.restore_organization(id).await, Ok(true));
    assert_eq!(find().await, Some(id));
    let leave = Change::leave(bob.id, &[MEMBER]);
    assert_eq!(leave.write(store, id).await, Ok(Written::Done));
    assert_eq!(find().await, None);
}

/// STO-14: the purge of a user deletes the memberships and their roles.
pub async fn sto_14_deleting_the_user_deletes_the_memberships<S: OrganizationFixture>(case: S) {
    let store = case.store();
    let ada = given_user(store, 1).await;
    let bob = given_user(store, 2).await;
    let id = given_organization(store, 1, ada.id).await;
    case.insert_member(id, bob.id, &[ADMIN], at(2)).await;
    assert_eq!(store.delete_user(bob.id, at(3)).await, Ok(true));
    assert_eq!(store.purge_user(bob.id).await, Ok(true));
    given_user(store, 2).await;
    assert_eq!(store.find_member(id, bob.id).await, Ok(None));
    case.insert_member(id, bob.id, &[], at(4)).await;
    assert_eq!(roles_of(store, id, bob.id).await, Some(Vec::new()));
}

/// STO-19: the plan of a user has the count of the memberships and their roles.
pub async fn sto_19_count_purge_counts_the_memberships_of_the_user<S: OrganizationFixture>(
    case: S,
) {
    let (id, ada, bob) = given_two_owners(&case).await;
    let store = case.store();
    let session = given_session(store, 1, ada).await.id;
    let set = store.set_session_organization(session, id).await;
    assert_eq!(set, Ok(true));
    // The fixture keeps the sessions. Thus each table has a row to count.
    case.mark_user_deleted(ada, at(3)).await;
    case.mark_user_deleted(bob, at(3)).await;
    let count = async |user, table| {
        let plan = store.count_purge(user).await.unwrap().unwrap();
        let mut rows = plan.iter().filter(|rows| rows.table == table);
        rows.next().map(|rows| rows.rows)
    };
    for (user, sessions) in [(ada, 1), (bob, 0)] {
        assert_eq!(count(user, "pqauth_memberships").await, Some(1));
        assert_eq!(count(user, "pqauth_membership_roles").await, Some(1));
        let rows = count(user, "pqauth_session_organizations").await;
        assert_eq!(rows, Some(sessions));
    }
}
