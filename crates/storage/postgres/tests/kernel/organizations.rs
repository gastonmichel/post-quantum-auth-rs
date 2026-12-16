//! The races of the organizations on Postgres (ORG-4, STO-3, STO-19).
//!
//! Each call uses a different connection. A test holds the lock of the organization row, until
//! the batches wait. Thus the batches always run at the same time.

use pqauth_core::session::{
    AuthMethod, MethodRecord, Session, SessionRows, SessionStore as _, Strength,
};
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::{User, UserStore as _};
use pqauth_organizations::store::{
    Authority, Created, MemberUpdate, OrganizationStore as _, StoredOrganization, Written,
};
use pqauth_store_postgres::PgStore;
use pqauth_types::{OrganizationId, SessionId, Timestamp, UserId};
use sqlx::types::Uuid;
use sqlx::types::time::OffsetDateTime;
use sqlx::{PgPool, Postgres, Transaction};

use crate::support::{
    TestDatabase, commit_when_a_connection_waits, commit_when_connections_wait, run,
};

const LOCK_PRINCIPALS: &str = include_str!("../../sql/organizations/principals_lock.sql");
const LOCK_ORGANIZATION: &str = include_str!("../../sql/organizations/organization_lock.sql");
const CREATE_MEMBER: &str = include_str!("../../sql/organizations/member_create.sql");
const CREATE_ROLES: &str = include_str!("../../sql/organizations/member_roles_create.sql");
const DELETE_ROLES: &str = include_str!("../../sql/organizations/member_roles_delete.sql");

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

async fn given_user(store: &PgStore, n: u8) -> UserId {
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
    store: &PgStore,
    pool: &PgPool,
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
        store: &PgStore,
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
    async fn run(self, store: &PgStore, organization: OrganizationId, user: UserId) -> bool {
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
async fn assert_one_owner(store: &PgStore, organization: OrganizationId) {
    let owners = store.list_owners(organization).await.unwrap();
    assert_eq!(owners.len(), 1);
    let owner = owners[0].id;
    // The count is 1, because the last owner cannot leave.
    let leave = change(&organization, owner, &["owner"], owner, &["owner"]);
    assert_eq!(leave.write(store, None).await, Ok(Written::LastOwner));
}

fn uuid(id: impl core::fmt::Display) -> Uuid {
    id.to_string().parse().unwrap()
}

async fn given_member(pool: &PgPool, organization: OrganizationId, user: UserId) {
    let member = sqlx::query(CREATE_MEMBER)
        .bind(uuid(organization))
        .bind(uuid(user))
        .bind(OffsetDateTime::UNIX_EPOCH);
    member.execute(pool).await.unwrap();
    let roles = sqlx::query(CREATE_ROLES)
        .bind(uuid(organization))
        .bind(uuid(user))
        .bind(roles(&["member"]));
    roles.execute(pool).await.unwrap();
}

/// Starts a transaction that holds the row of the organization.
async fn hold(pool: &PgPool, organization: OrganizationId) -> Transaction<'static, Postgres> {
    let mut transaction = pool.begin().await.unwrap();
    let lock = sqlx::query(LOCK_ORGANIZATION).bind(uuid(organization));
    lock.execute(&mut *transaction).await.unwrap();
    transaction
}

#[test]
fn org_4_two_changes_at_the_same_time_cannot_remove_the_two_last_owners() {
    for (first, second) in pairs(user(1), user(2)) {
        let database = TestDatabase::migrated("org_4_owners");
        run(async {
            let pool = database.pool().await;
            let store = PgStore::new(pool.clone());
            let (ada, bob) = (given_user(&store, 1).await, given_user(&store, 2).await);
            let organization = given_owners(&store, &pool, 1, ada, bob).await;
            let lock = hold(&pool, organization).await;
            let tasks = [(first, ada), (second, bob)].map(|(removal, user)| {
                let store = store.clone();
                tokio::task::spawn(async move { removal.run(&store, organization, user).await })
            });
            commit_when_connections_wait(&pool, lock, 2, &tasks).await;
            let mut written = 0;
            for task in tasks {
                written += u8::from(task.await.unwrap());
            }
            assert_eq!(written, 1, "{first:?} {second:?}");
            assert_one_owner(&store, organization).await;
        });
    }
}

/// The two users own the two organizations, and the organization with the higher identifier has
/// the older rows. The batches must lock the organizations in the sequence of the identifiers.
#[test]
fn org_4_the_deletions_of_two_owners_of_two_organizations_do_not_wait_in_a_cycle() {
    let database = TestDatabase::migrated("org_4_cycle");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let (ada, bob) = (given_user(&store, 1).await, given_user(&store, 2).await);
        let second = given_owners(&store, &pool, 2, bob, ada).await;
        let first = given_owners(&store, &pool, 1, ada, bob).await;
        let lock = hold(&pool, first).await;
        let tasks = [ada, bob].map(|user| {
            let store = store.clone();
            tokio::task::spawn(async move { store.delete_user(user, at(1)).await })
        });
        commit_when_connections_wait(&pool, lock, 2, &tasks).await;
        let mut results = Vec::new();
        for task in tasks {
            results.push(task.await.unwrap());
        }
        results.sort_by_key(Result::is_err);
        assert_eq!(results, [Ok(true), Err(StoreError::LastOwner)]);
        assert_one_owner(&store, first).await;
        assert_one_owner(&store, second).await;
    });
}

#[test]
fn org_4_a_change_that_waits_for_the_loss_of_the_role_of_the_caller_writes_nothing() {
    let database = TestDatabase::migrated("org_4_stale");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let (ada, bob) = (given_user(&store, 1).await, given_user(&store, 2).await);
        let eve = given_user(&store, 3).await;
        let organization = given_owners(&store, &pool, 1, ada, bob).await;
        given_member(&pool, organization, eve).await;
        // A batch took the role of bob, and it did not commit.
        let mut first = pool.begin().await.unwrap();
        let mut principals = vec![uuid(organization), uuid(ada), uuid(bob)];
        principals.sort_unstable();
        let lock = sqlx::query(LOCK_PRINCIPALS).bind(principals);
        lock.execute(&mut *first).await.unwrap();
        let delete = sqlx::query(DELETE_ROLES);
        let delete = delete.bind(uuid(organization)).bind(uuid(bob));
        delete.execute(&mut *first).await.unwrap();
        let other = store.clone();
        let batch = tokio::task::spawn(async move {
            let update = change(&organization, bob, &["owner"], eve, &["member"]);
            update.write(&other, Some(&["owner"])).await
        });
        commit_when_a_connection_waits(&pool, first, &batch).await;
        assert_eq!(batch.await.unwrap(), Ok(Written::Stale));
        let member = store.find_member(organization, eve).await.unwrap().unwrap();
        assert_eq!(member.roles, ["member"]);
    });
}

#[test]
fn org_4_a_member_who_becomes_an_owner_during_the_deletion_does_not_stay_in_the_count() {
    let database = TestDatabase::migrated("org_4_promotion");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let (ada, bob) = (given_user(&store, 1).await, given_user(&store, 2).await);
        let eve = given_user(&store, 3).await;
        let organization = given_owners(&store, &pool, 1, ada, bob).await;
        given_member(&pool, organization, eve).await;
        let lock = hold(&pool, organization).await;
        let promotion = {
            let store = store.clone();
            tokio::task::spawn(async move {
                let update = change(&organization, ada, &["owner"], eve, &["member"]);
                let written = update.write(&store, Some(&["owner"])).await.unwrap();
                assert!(matches!(written, Written::Done | Written::Stale));
            })
        };
        let deletion = {
            let store = store.clone();
            tokio::task::spawn(async move {
                assert_eq!(store.delete_user(eve, at(1)).await, Ok(true));
            })
        };
        let tasks = [promotion, deletion];
        commit_when_connections_wait(&pool, lock, 2, &tasks).await;
        for task in tasks {
            task.await.unwrap();
        }
        let leave = change(&organization, bob, &["owner"], bob, &["owner"]);
        assert_eq!(leave.write(&store, None).await, Ok(Written::Done));
        assert_one_owner(&store, organization).await;
    });
}

#[test]
fn org_4_a_restore_and_the_deletion_of_the_last_owner_leave_no_organization_with_no_owner() {
    let database = TestDatabase::migrated("org_4_restore");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let (ada, bob) = (given_user(&store, 1).await, given_user(&store, 2).await);
        let organization = given_owners(&store, &pool, 1, ada, bob).await;
        assert_eq!(store.delete_user(bob, at(1)).await, Ok(true));
        let deleted = store.delete_organization(organization, None, at(1)).await;
        assert_eq!(deleted, Ok(Written::Done));
        let lock = hold(&pool, organization).await;
        let tasks = [true, false].map(|restores| {
            let store = store.clone();
            tokio::task::spawn(async move {
                if restores {
                    store.restore_organization(organization).await
                } else {
                    store.delete_user(ada, at(2)).await
                }
            })
        });
        commit_when_connections_wait(&pool, lock, 2, &tasks).await;
        let mut results = Vec::new();
        for task in tasks {
            results.push(task.await.unwrap());
        }
        results.sort_by_key(Result::is_err);
        assert_eq!(results, [Ok(true), Err(StoreError::LastOwner)]);
        let active = store.organization_is_active(organization).await.unwrap();
        let ada = store.find_user(ada).await.unwrap();
        assert_eq!(active, ada.is_some());
    });
}

/// Writes a session of `user` that prefers `organization`.
async fn given_preference(store: &PgStore, user: UserId, organization: OrganizationId) {
    let session = Session {
        id: SessionId::new(at(0), [1; 10]).unwrap(),
        user_id: user,
        created_at: at(0),
        last_seen_at: at(0),
        idle_expires_at: at(600),
        absolute_expires_at: at(3600),
        authenticated_at: at(0),
        assurance: 1,
        fresh_assurance: 1,
        classical: false,
        persistent: true,
        ip: None,
        user_agent: None,
    };
    let id = session.id;
    let rows = SessionRows {
        session,
        token_digest: TokenDigest::from_bytes([1; 32]),
        methods: vec![MethodRecord {
            method: AuthMethod::Password,
            strength: Strength::Symmetric,
            at: at(0),
        }],
    };
    store.create_session(&rows).await.unwrap();
    let written = store.set_session_organization(id, organization).await;
    assert_eq!(written, Ok(true));
}

/// The deletion of the user locks the preference of the session, and then the organization. The
/// purge must lock them in the same sequence. With a different sequence, the two batches wait
/// for each other after the release of the organization, and the database aborts one of them.
#[test]
fn sto_19_the_purge_of_an_organization_and_the_deletion_of_its_owner_do_not_wait_in_a_cycle() {
    for purge_is_first in [true, false] {
        let database = TestDatabase::migrated("sto_19_purge_cycle");
        run(async {
            let pool = database.pool().await;
            let store = PgStore::new(pool.clone());
            let (ada, bob) = (given_user(&store, 1).await, given_user(&store, 2).await);
            let organization = given_owners(&store, &pool, 1, ada, bob).await;
            given_preference(&store, ada, organization).await;
            let deleted = store.delete_organization(organization, None, at(1)).await;
            assert_eq!(deleted, Ok(Written::Done));
            let start = |purges: bool| {
                let store = store.clone();
                tokio::task::spawn(async move {
                    if purges {
                        store.purge_organization(organization, Some(at(2))).await
                    } else {
                        store.delete_user(ada, at(2)).await
                    }
                })
            };
            let lock = hold(&pool, organization).await;
            let first = start(purge_is_first);
            // The first batch is the first one that gets the organization after the release.
            loop {
                let waits = sqlx::query_scalar(include_str!("../sql/lock_waits.sql"));
                let waits: i64 = waits.fetch_one(&pool).await.unwrap();
                if waits >= 1 {
                    break;
                }
                assert!(!first.is_finished(), "the first batch must wait");
                tokio::task::yield_now().await;
            }
            let tasks = [first, start(!purge_is_first)];
            commit_when_connections_wait(&pool, lock, 2, &tasks).await;
            for task in tasks {
                assert_eq!(task.await.unwrap(), Ok(true), "{purge_is_first}");
            }
            assert_eq!(store.find_user(ada).await, Ok(None));
            assert_eq!(store.slug_exists("organization-1").await, Ok(false));
        });
    }
}

#[test]
fn org_4_a_creation_that_waits_for_the_deletion_of_the_user_writes_nothing() {
    let database = TestDatabase::migrated("org_4_create");
    run(async {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let ada = given_user(&store, 1).await;
        let mut delete = pool.begin().await.unwrap();
        let mark = sqlx::query(include_str!("../sql/user_mark_deleted.sql"));
        let mark = mark.bind(uuid(ada)).bind(OffsetDateTime::UNIX_EPOCH);
        mark.execute(&mut *delete).await.unwrap();
        let other = store.clone();
        let batch = tokio::task::spawn(async move {
            let organization = StoredOrganization {
                id: organization(1),
                name: String::from("N"),
                slug: String::from("new"),
                logo_url: None,
                created_at: at(0),
                updated_at: at(0),
            };
            other.create_organization(&organization, ada, 5).await
        });
        commit_when_a_connection_waits(&pool, delete, &batch).await;
        assert_eq!(batch.await.unwrap(), Err(StoreError::Deleted));
        assert_eq!(store.slug_exists("new").await, Ok(false));
    });
}
