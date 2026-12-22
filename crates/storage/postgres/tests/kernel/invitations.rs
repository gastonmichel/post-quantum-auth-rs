//! The races of the invitations on Postgres (ORG-3, STO-3, STO-19).
//!
//! Each call uses a different connection. A test holds the lock of the organization row, until
//! the batches wait. Thus the batches always run at the same time.

use pqauth_core::store::{Committed, StoreError, TokenDigest};
use pqauth_core::user::{User, UserStore as _};
use pqauth_organizations::store::{
    Acceptance, Answered, Authority, Created, InvitationStatus, InvitationStore as _, Invited,
    MemberUpdate, NewInvitation, OrganizationStore as _, StoredOrganization, Written,
};
use pqauth_store_postgres::PgStore;
use pqauth_types::{Email, InvitationId, OrganizationId, Timestamp, UserId};
use sqlx::types::Uuid;
use sqlx::types::time::OffsetDateTime;
use sqlx::{PgPool, Postgres, Transaction};

use crate::support::{TestDatabase, commit_when_connections_wait, run};

const LOCK_ORGANIZATION: &str = include_str!("../../sql/organizations/organization_lock.sql");
const CREATE_MEMBER: &str = include_str!("../../sql/organizations/member_create.sql");
const CREATE_ROLES: &str = include_str!("../../sql/organizations/member_roles_create.sql");
const CREATE_INVITATION: &str = include_str!("../../sql/organizations/invitation_create.sql");

/// A UUID of version 4. Postgres accepts it, but it is not an `InvitationId`.
const NOT_AN_ID: &str = "550e8400-e29b-41d4-a716-446655440000";

fn at(seconds: i64) -> Timestamp {
    Timestamp::from_unix_micros(1_796_460_191_000_000 + seconds * 1_000_000).unwrap()
}

fn uuid(id: impl core::fmt::Display) -> Uuid {
    id.to_string().parse().unwrap()
}

fn roles(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

fn address(n: u8) -> Email {
    Email::new(format!("user{n}@example.com"))
}

/// An organization with the owner 1, the administrator 2, and the user 3, who is not a member.
#[derive(Clone)]
struct World {
    store: PgStore,
    pool: PgPool,
    organization: OrganizationId,
    owner: UserId,
    admin: UserId,
    eve: UserId,
}

impl World {
    async fn new(database: &TestDatabase) -> Self {
        let pool = database.pool().await;
        let store = PgStore::new(pool.clone());
        let mut users = Vec::new();
        for n in 1..=3 {
            let user = User {
                id: UserId::new(at(0), [n; 10]).unwrap(),
                email: Some(address(n)),
                email_verified_at: Some(at(0)),
                name: None,
            };
            store.create_user(&user, at(0)).await.unwrap();
            users.push(user.id);
        }
        let organization = StoredOrganization {
            id: OrganizationId::new(at(0), [101; 10]).unwrap(),
            name: String::from("Example"),
            slug: String::from("example"),
            logo_url: None,
            created_at: at(0),
            updated_at: at(0),
        };
        let created = store.create_organization(&organization, users[0], 100);
        assert_eq!(created.await, Ok(Created::Done));
        let world = Self {
            store,
            pool,
            organization: organization.id,
            owner: users[0],
            admin: users[1],
            eve: users[2],
        };
        let member = sqlx::query(CREATE_MEMBER)
            .bind(uuid(world.organization))
            .bind(uuid(world.admin))
            .bind(OffsetDateTime::UNIX_EPOCH);
        member.execute(&world.pool).await.unwrap();
        let admin = sqlx::query(CREATE_ROLES)
            .bind(uuid(world.organization))
            .bind(uuid(world.admin))
            .bind(roles(&["admin"]));
        admin.execute(&world.pool).await.unwrap();
        world
    }

    /// Starts a transaction that holds the row of the organization.
    async fn hold(&self) -> Transaction<'static, Postgres> {
        let mut transaction = self.pool.begin().await.unwrap();
        let lock = sqlx::query(LOCK_ORGANIZATION).bind(uuid(self.organization));
        lock.execute(&mut *transaction).await.unwrap();
        transaction
    }

    /// Writes the invitation `n` of the administrator to the address of the user `to`.
    async fn invite(&self, n: u8, to: u8, max_open: u32) -> Result<Invited, StoreError> {
        let new = NewInvitation {
            id: InvitationId::new(at(0), [n; 10]).unwrap(),
            organization: self.organization,
            inviter: Authority {
                caller: self.admin,
                roles: &roles(&["admin"]),
            },
            can_read_members: true,
            email: &address(to),
            roles: &roles(&["member"]),
            token_digest: &TokenDigest::from_bytes([n; 32]),
            created_at: at(0),
            expires_at: at(1_000),
            max_open,
        };
        self.store.create_invitation(&new).await
    }

    /// The user 3 accepts the invitation 1.
    async fn accept(&self) -> Answered {
        let acceptance = Acceptance {
            invitation: InvitationId::new(at(0), [1; 10]).unwrap(),
            organization: self.organization,
            inviter: Authority {
                caller: self.admin,
                roles: &roles(&["admin"]),
            },
            user: self.eve,
            roles: &roles(&["member"]),
            now: at(1),
        };
        self.store.accept_invitation(&acceptance).await.unwrap()
    }

    /// The owner removes the administrator.
    async fn remove_admin(&self) -> Written {
        let update = MemberUpdate {
            organization: self.organization,
            authority: Authority {
                caller: self.owner,
                roles: &roles(&["owner"]),
            },
            member: self.admin,
            roles: &roles(&["admin"]),
            new_roles: None,
        };
        self.store.update_member(&update).await.unwrap()
    }

    /// Gives `true` if the user 3 is a member with the role of the invitation.
    async fn eve_is_member(&self) -> bool {
        let found = self.store.find_member(self.organization, self.eve).await;
        let found = found.unwrap();
        if let Some(member) = &found {
            assert_eq!(member.roles, ["member"]);
        }
        found.is_some()
    }

    async fn status(&self) -> InvitationStatus {
        let id = InvitationId::new(at(0), [1; 10]).unwrap();
        let found = self.store.find_invitation(self.organization, id).await;
        found.unwrap().unwrap().status
    }
}

#[test]
fn org_3_two_acceptances_that_wait_for_the_organization_give_one_member() {
    let database = TestDatabase::migrated("org_3_accept");
    run(async {
        let world = World::new(&database).await;
        let invited = world.invite(1, 3, 100).await;
        assert_eq!(invited, Ok(Invited::Done { replaced: None }));
        let lock = world.hold().await;
        let tasks = [(); 2].map(|()| {
            let world = world.clone();
            tokio::task::spawn(async move { world.accept().await })
        });
        commit_when_connections_wait(&world.pool, lock, 2, &tasks).await;
        let mut answers = Vec::new();
        for task in tasks {
            answers.push(task.await.unwrap());
        }
        answers.sort_by_key(|answer| *answer != Answered::Done);
        assert_eq!(answers, [Answered::Done, Answered::Closed]);
        assert!(world.eve_is_member().await);
        assert_eq!(world.store.count_members(world.organization).await, Ok(3));
    });
}

/// The removal of the inviter comes before or after the acceptance. The member exists only if
/// the inviter had the role at the time of the acceptance.
#[test]
fn org_3_an_acceptance_and_the_removal_of_the_inviter_run_one_after_the_other() {
    for removal_first in [true, false] {
        let database = TestDatabase::migrated("org_3_removal");
        run(async {
            let world = World::new(&database).await;
            world.invite(1, 3, 100).await.unwrap();
            let lock = world.hold().await;
            let accept = {
                let world = world.clone();
                async move { world.accept().await == Answered::Done }
            };
            let remove = {
                let world = world.clone();
                async move { world.remove_admin().await == Written::Done }
            };
            let tasks = if removal_first {
                let first = tokio::task::spawn(remove);
                [first, tokio::task::spawn(accept)]
            } else {
                let first = tokio::task::spawn(accept);
                [first, tokio::task::spawn(remove)]
            };
            commit_when_connections_wait(&world.pool, lock, 2, &tasks).await;
            let mut done = Vec::new();
            for task in tasks {
                done.push(task.await.unwrap());
            }
            let [removed, accepted] = if removal_first {
                [done[0], done[1]]
            } else {
                [done[1], done[0]]
            };
            assert!(removed);
            assert_eq!(world.eve_is_member().await, accepted);
            let status = if accepted {
                InvitationStatus::Accepted
            } else {
                InvitationStatus::Pending
            };
            assert_eq!(world.status().await, status);
            let admin = world.store.find_member(world.organization, world.admin);
            assert_eq!(admin.await, Ok(None));
        });
    }
}

/// The person becomes a member in a batch that commits while the creation waits for it.
#[test]
fn org_3_a_creation_that_waits_for_the_new_member_writes_no_invitation() {
    let database = TestDatabase::migrated("org_3_member");
    run(async {
        let world = World::new(&database).await;
        world.invite(1, 3, 100).await.unwrap();
        let mut acceptance = world.hold().await;
        let member = sqlx::query(CREATE_MEMBER)
            .bind(uuid(world.organization))
            .bind(uuid(world.eve))
            .bind(OffsetDateTime::UNIX_EPOCH);
        member.execute(&mut *acceptance).await.unwrap();
        let create = {
            let world = world.clone();
            [tokio::task::spawn(
                async move { world.invite(2, 3, 100).await },
            )]
        };
        commit_when_connections_wait(&world.pool, acceptance, 1, &create).await;
        for task in create {
            assert_eq!(task.await.unwrap(), Ok(Invited::AlreadyMember));
        }
        assert_eq!(world.status().await, InvitationStatus::Pending);
        let list = world.store.list_invitations(world.organization, None, 100);
        assert_eq!(list.await.unwrap().len(), 1);
    });
}

/// The inviter loses the role in a batch that commits while the acceptance waits for it.
#[test]
fn org_3_an_acceptance_that_waits_for_the_removal_of_the_inviter_adds_no_member() {
    let database = TestDatabase::migrated("org_3_stale");
    run(async {
        let world = World::new(&database).await;
        world.invite(1, 3, 100).await.unwrap();
        let mut removal = world.hold().await;
        let delete = sqlx::query(include_str!("../../sql/organizations/member_delete.sql"))
            .bind(uuid(world.organization))
            .bind(uuid(world.admin));
        delete.execute(&mut *removal).await.unwrap();
        let accept = {
            let world = world.clone();
            [tokio::task::spawn(async move { world.accept().await })]
        };
        commit_when_connections_wait(&world.pool, removal, 1, &accept).await;
        for task in accept {
            assert_eq!(task.await.unwrap(), Answered::Stale);
        }
        assert!(!world.eve_is_member().await);
        assert_eq!(world.status().await, InvitationStatus::Pending);
    });
}

#[test]
fn org_3_an_acceptance_that_waits_for_the_deletion_of_the_organization_adds_no_member() {
    let database = TestDatabase::migrated("org_3_deletion");
    run(async {
        let world = World::new(&database).await;
        world.invite(1, 3, 100).await.unwrap();
        let mut deletion = world.hold().await;
        let delete = sqlx::query(include_str!(
            "../../sql/organizations/organization_delete.sql"
        ))
        .bind(uuid(world.organization))
        .bind(OffsetDateTime::UNIX_EPOCH);
        delete.execute(&mut *deletion).await.unwrap();
        let accept = {
            let world = world.clone();
            [tokio::task::spawn(async move { world.accept().await })]
        };
        commit_when_connections_wait(&world.pool, deletion, 1, &accept).await;
        for task in accept {
            assert_eq!(task.await.unwrap(), Answered::Stale);
        }
        let restored = world.store.restore_organization(world.organization).await;
        assert_eq!(restored, Ok(true));
        assert!(!world.eve_is_member().await);
    });
}

/// The batch locks the principal of the user. Without this lock, a deleted user becomes an owner
/// in the count of the owners (ORG-4, STO-19).
#[test]
fn org_3_an_acceptance_that_waits_for_the_deletion_of_the_user_adds_no_member() {
    let database = TestDatabase::migrated("org_3_user");
    run(async {
        let world = World::new(&database).await;
        world.invite(1, 3, 100).await.unwrap();
        let mut deletion = world.pool.begin().await.unwrap();
        let mark = sqlx::query(include_str!("../sql/user_mark_deleted.sql"))
            .bind(uuid(world.eve))
            .bind(OffsetDateTime::UNIX_EPOCH);
        mark.execute(&mut *deletion).await.unwrap();
        let accept = {
            let world = world.clone();
            [tokio::task::spawn(async move { world.accept().await })]
        };
        commit_when_connections_wait(&world.pool, deletion, 1, &accept).await;
        for task in accept {
            assert_eq!(task.await.unwrap(), Answered::Stale);
        }
        assert_eq!(world.store.restore_user(world.eve).await, Ok(true));
        assert!(!world.eve_is_member().await);
        assert_eq!(world.status().await, InvitationStatus::Pending);
    });
}

/// The two batches use the same sequence of the locks. Thus they do not wait in a cycle.
#[test]
fn org_3_an_acceptance_and_the_deletion_of_the_organization_both_complete() {
    let database = TestDatabase::migrated("org_3_accept_delete");
    run(async {
        let world = World::new(&database).await;
        world.invite(1, 3, 100).await.unwrap();
        let lock = world.hold().await;
        let accept = {
            let world = world.clone();
            tokio::task::spawn(async move { world.accept().await == Answered::Done })
        };
        let delete = {
            let world = world.clone();
            tokio::task::spawn(async move {
                let deleted = world
                    .store
                    .delete_organization(world.organization, None, at(2));
                assert_eq!(deleted.await, Ok(Written::Done));
                true
            })
        };
        let tasks = [accept, delete];
        commit_when_connections_wait(&world.pool, lock, 2, &tasks).await;
        let [accept, delete] = tasks;
        let accepted = accept.await.unwrap();
        assert!(delete.await.unwrap());
        let restored = world.store.restore_organization(world.organization).await;
        assert_eq!(restored, Ok(true));
        assert_eq!(world.eve_is_member().await, accepted);
    });
}

#[test]
fn org_3_two_creations_at_the_limit_write_one_invitation() {
    let database = TestDatabase::migrated("org_3_limit");
    run(async {
        let world = World::new(&database).await;
        world.invite(1, 3, 2).await.unwrap();
        let lock = world.hold().await;
        let tasks = [2, 3].map(|n| {
            let world = world.clone();
            tokio::task::spawn(async move { world.invite(n, 10 + n, 2).await })
        });
        commit_when_connections_wait(&world.pool, lock, 2, &tasks).await;
        let mut results = Vec::new();
        for task in tasks {
            results.push(task.await.unwrap().unwrap());
        }
        results.sort_by_key(|result| *result == Invited::MaximumOpen);
        let new = Invited::Done { replaced: None };
        assert_eq!(results, [new, Invited::MaximumOpen]);
        let list = world.store.list_invitations(world.organization, None, 100);
        assert_eq!(list.await.unwrap().len(), 2);
    });
}

#[test]
fn org_3_two_creations_to_the_same_address_leave_one_pending_invitation() {
    let database = TestDatabase::migrated("org_3_address");
    run(async {
        let world = World::new(&database).await;
        let lock = world.hold().await;
        let tasks = [1, 2].map(|n| {
            let world = world.clone();
            tokio::task::spawn(async move { world.invite(n, 3, 100).await })
        });
        commit_when_connections_wait(&world.pool, lock, 2, &tasks).await;
        let mut replaced = Vec::new();
        for task in tasks {
            let Invited::Done { replaced: earlier } = task.await.unwrap().unwrap() else {
                panic!("each creation writes its invitation");
            };
            replaced.extend(earlier);
        }
        // The second batch replaced the invitation of the first one.
        assert_eq!(replaced.len(), 1);
        let list = world.store.list_invitations(world.organization, None, 100);
        for invitation in list.await.unwrap() {
            let expected = if invitation.id == replaced[0] {
                InvitationStatus::Canceled
            } else {
                InvitationStatus::Pending
            };
            assert_eq!(invitation.status, expected);
        }
    });
}

/// STO-3: the identifier of the replaced invitation is not an `InvitationId`. The batch cancels
/// it, writes the new invitation, and gives the error of the row with the result.
#[test]
fn sto_3_create_invitation_committed_gives_the_new_invitation_and_the_error_of_the_row() {
    let database = TestDatabase::migrated("sto_3_invitation");
    run(async {
        let world = World::new(&database).await;
        let corrupt = sqlx::query(CREATE_INVITATION)
            .bind(uuid(NOT_AN_ID))
            .bind(uuid(world.organization))
            .bind("user3@example.com")
            .bind(uuid(world.admin))
            .bind([9_u8; 32].as_slice())
            .bind(OffsetDateTime::UNIX_EPOCH)
            .bind(OffsetDateTime::UNIX_EPOCH)
            .execute(&world.pool);
        corrupt.await.unwrap();
        let admin = roles(&["admin"]);
        let member = roles(&["member"]);
        let email = address(3);
        let new = NewInvitation {
            id: InvitationId::new(at(0), [2; 10]).unwrap(),
            organization: world.organization,
            inviter: Authority {
                caller: world.admin,
                roles: &admin,
            },
            can_read_members: true,
            email: &email,
            roles: &member,
            token_digest: &TokenDigest::from_bytes([2; 32]),
            created_at: at(0),
            expires_at: at(1_000),
            max_open: 100,
        };
        let created = world.store.create_invitation_committed(&new).await;
        let done = Invited::Done { replaced: None };
        let expected = (done, Err(StoreError::InvalidRow));
        assert_eq!(created.map(Committed::into_parts), Ok(expected));
        let found = world.store.find_invitation(world.organization, new.id);
        let status = found.await.unwrap().unwrap().status;
        assert_eq!(status, InvitationStatus::Pending);
        // The batch canceled the corrupt invitation. Thus a new invitation replaces only the
        // invitation 2.
        let again = NewInvitation {
            id: InvitationId::new(at(0), [3; 10]).unwrap(),
            token_digest: &TokenDigest::from_bytes([3; 32]),
            ..new
        };
        let created = world.store.create_invitation_committed(&again).await;
        let replaced = Invited::Done {
            replaced: Some(new.id),
        };
        assert_eq!(created.map(Committed::into_parts), Ok((replaced, Ok(()))));
    });
}
