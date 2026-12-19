//! The races of the organizations on SQLite, with a database file and one connection for each
//! change (ORG-4, STO-3).

use pqauth_core::store::StoreError;
use pqauth_core::user::{User, UserStore as _};
use pqauth_organizations::store::{
    Authority, Created, MemberUpdate, OrganizationStore as _, StoredOrganization, Written,
};
use pqauth_store_sqlite::SqliteStore;
use pqauth_types::{OrganizationId, Timestamp, UserId};
use sqlx::SqlitePool;

use crate::support::{TestFile, run};

const CREATE_MEMBER: &str = include_str!("../../sql/organizations/member_create.sql");
const CREATE_ROLE: &str = include_str!("../../sql/organizations/member_role_create.sql");

fn at(seconds: i64) -> Timestamp {
    Timestamp::from_unix_micros(1_796_460_191_000_000 + seconds * 1_000_000).unwrap()
}

fn user(n: u8) -> UserId {
    UserId::new(at(0), [n; 10]).unwrap()
}

fn organization(n: u8) -> OrganizationId {
    OrganizationId::new(at(0), [100 + n; 10]).unwrap()
}

fn roles(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

async fn given_user(store: &SqliteStore, n: u8) -> UserId {
    let user = User {
        id: user(n),
        email: None,
        email_verified_at: None,
        name: None,
    };
    store.create_user(&user, at(0)).await.unwrap();
    user.id
}

/// Writes the organization `n` with the owners `first` and `second`. A member comes only from
/// an invitation (ORG-3), thus a statement writes the second one.
async fn given_owners(
    store: &SqliteStore,
    pool: &SqlitePool,
    n: u8,
    first: UserId,
    second: UserId,
) -> OrganizationId {
    let organization = StoredOrganization {
        id: organization(n),
        name: format!("Organization {n}"),
        slug: format!("organization-{n}"),
        logo_url: None,
        created_at: at(0),
        updated_at: at(0),
    };
    let created = store.create_organization(&organization, first, 100).await;
    assert_eq!(created, Ok(Created::Done));
    given_member(pool, organization.id, second).await;
    let update = change(&organization.id, first, &["owner"], second, &["member"]);
    let promoted = update.write(store, Some(&["owner"])).await;
    assert_eq!(promoted, Ok(Written::Done));
    organization.id
}

/// A change by a caller, with the roles that the feature read before.
struct Change {
    organization: OrganizationId,
    caller: UserId,
    caller_roles: Vec<String>,
    member: UserId,
    member_roles: Vec<String>,
}

fn change(
    organization: &OrganizationId,
    caller: UserId,
    caller_roles: &[&str],
    member: UserId,
    member_roles: &[&str],
) -> Change {
    Change {
        organization: *organization,
        caller,
        caller_roles: roles(caller_roles),
        member,
        member_roles: roles(member_roles),
    }
}

impl Change {
    async fn write(
        &self,
        store: &SqliteStore,
        new_roles: Option<&[&str]>,
    ) -> Result<Written, StoreError> {
        let new_roles = new_roles.map(roles);
        let update = MemberUpdate {
            organization: self.organization,
            authority: Authority {
                caller: self.caller,
                roles: &self.caller_roles,
            },
            member: self.member,
            roles: &self.member_roles,
            new_roles: new_roles.as_deref(),
        };
        store.update_member(&update).await
    }
}

/// One change of the owner `user` that removes one owner of each organization.
#[derive(Debug, Clone, Copy)]
enum Removal {
    /// The user demotes that same user.
    Demotion,
    /// The user demotes the other owner.
    DemotionOf(UserId),
    /// The user leaves.
    Leave,
    /// The application deletes the user.
    Deletion,
}

impl Removal {
    /// Gives `true` if the change wrote, and `false` if the rules refused it.
    async fn run(self, store: &SqliteStore, organization: OrganizationId, user: UserId) -> bool {
        let owner = &["owner"];
        let own = change(&organization, user, owner, user, owner);
        let written = match self {
            Self::Demotion => own.write(store, Some(&["member"])).await,
            Self::DemotionOf(other) => {
                let change = change(&organization, user, owner, other, owner);
                change.write(store, Some(&["member"])).await
            }
            Self::Leave => own.write(store, None).await,
            Self::Deletion => match store.delete_user(user, at(1)).await {
                Ok(deleted) => return deleted,
                Err(error) => {
                    assert_eq!(error, StoreError::LastOwner);
                    return false;
                }
            },
        };
        match written.unwrap() {
            Written::Done => true,
            Written::Stale | Written::LastOwner => false,
            Written::SlugTaken => panic!("{self:?}"),
        }
    }
}

/// Each pair of changes of the two owners that would leave no owner.
fn pairs(first: UserId, second: UserId) -> Vec<(Removal, Removal)> {
    use Removal::{Deletion, Demotion, DemotionOf, Leave};
    vec![
        (Demotion, Demotion),
        (DemotionOf(second), DemotionOf(first)),
        (Demotion, Leave),
        (Leave, Leave),
        (Leave, Deletion),
        (Demotion, Deletion),
        (Deletion, Deletion),
    ]
}

/// Makes sure that the organization has exactly one active owner, and that the counter agrees.
async fn assert_one_owner(store: &SqliteStore, organization: OrganizationId) {
    let owners = store.list_owners(organization).await.unwrap();
    assert_eq!(owners.len(), 1);
    let owner = owners[0].id;
    // The count is 1, because the last owner cannot leave.
    let leave = change(&organization, owner, &["owner"], owner, &["owner"]);
    assert_eq!(leave.write(store, None).await, Ok(Written::LastOwner));
}

async fn given_member(pool: &SqlitePool, organization: OrganizationId, user: UserId) {
    let member = sqlx::query(CREATE_MEMBER)
        .bind(organization.to_string())
        .bind(user.to_string())
        .bind(0);
    member.execute(pool).await.unwrap();
    let role = sqlx::query(CREATE_ROLE)
        .bind(organization.to_string())
        .bind(user.to_string())
        .bind("member");
    role.execute(pool).await.unwrap();
}

#[test]
fn org_4_two_changes_at_the_same_time_cannot_remove_the_two_last_owners() {
    for (first, second) in pairs(user(1), user(2)) {
        let file = TestFile::new("org_4_owners");
        run(async {
            let pool = file.pool().await;
            let store = SqliteStore::new(pool.clone());
            store.migrate(at(0)).await.unwrap();
            let (ada, bob) = (given_user(&store, 1).await, given_user(&store, 2).await);
            let organization = given_owners(&store, &pool, 1, ada, bob).await;
            // The write lock of the database holds the two batches at their start.
            let lock = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
            let tasks = [(first, ada), (second, bob)].map(|(removal, user)| {
                let store = store.clone();
                tokio::task::spawn(async move { removal.run(&store, organization, user).await })
            });
            tokio::task::yield_now().await;
            lock.commit().await.unwrap();
            let mut written = 0;
            for task in tasks {
                written += u8::from(task.await.unwrap());
            }
            assert_eq!(written, 1, "{first:?} {second:?}");
            assert_one_owner(&store, organization).await;
        });
    }
}

/// Only a different program can write such a row (STO-3). The page must not hide it.
#[test]
fn sto_3_the_first_page_of_the_members_gives_an_error_for_the_smallest_time() {
    let file = TestFile::new("sto_3_smallest_time");
    run(async {
        let pool = file.pool().await;
        let store = SqliteStore::new(pool.clone());
        store.migrate(at(0)).await.unwrap();
        let (ada, bob) = (given_user(&store, 1).await, given_user(&store, 2).await);
        let new = StoredOrganization {
            id: organization(1),
            name: "Organization 1".to_owned(),
            slug: "organization-1".to_owned(),
            logo_url: None,
            created_at: at(0),
            updated_at: at(0),
        };
        let created = store.create_organization(&new, ada, 100).await;
        assert_eq!(created, Ok(Created::Done));
        let member = sqlx::query(CREATE_MEMBER)
            .bind(new.id.to_string())
            .bind(bob.to_string())
            .bind(i64::MIN);
        member.execute(&pool).await.unwrap();
        let listed = store.list_members(new.id, None, 100).await;
        assert_eq!(listed, Err(StoreError::InvalidRow));
    });
}
