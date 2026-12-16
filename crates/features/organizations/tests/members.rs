//! The routes of the members and the owner rules (ORG-1, ORG-4, API-8).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use pqauth_access::RoleBuilder;
use pqauth_core::events::{Actor, EventKind, MemberChange, Principal};
use pqauth_organizations::{AccessControl, ORGANIZATION_RESOURCES};
use pqauth_types::OrganizationId;
use serde_json::{Value, json};
use world::{CONFLICT, Client, DAY, DENIED, NOT_FOUND, REAUTHENTICATE, World, member_path};

/// The owner 1, the administrator 2 and the member 3 of one organization.
struct Team {
    world: World,
    org: String,
    owner: Client,
    admin: Client,
    member: Client,
}

impl Team {
    fn new() -> Self {
        Self::in_world(World::new())
    }

    fn in_world(world: World) -> Self {
        let [owner, admin, member] = [1, 2, 3].map(|n| world.client(n));
        let org = owner.create(&world, "example");
        world.join(&org, &admin, &["admin"]);
        world.join(&org, &member, &["member"]);
        Self {
            world,
            org,
            owner,
            admin,
            member,
        }
    }

    fn set_roles(&self, caller: &Client, member: &Client, roles: &[&str]) -> (u16, String) {
        let answer = caller.set_roles(&self.world, &self.org, member, roles);
        (answer.status, answer.code().1.to_owned())
    }

    fn remove(&self, caller: &Client, member: &Client) -> (u16, String) {
        let answer = caller.remove(&self.world, &self.org, member);
        (answer.status, answer.code().1.to_owned())
    }

    fn assert_roles(&self, member: &Client, roles: &[&str]) {
        let expected = roles.iter().map(|role| (*role).to_owned()).collect();
        assert_eq!(self.world.roles(&self.org, member), Some(expected));
    }

    fn members(&self, caller: &Client, rest: &str) -> world::Answer {
        let path = format!("/v1/organizations/{}/members{rest}", self.org);
        caller.get(&self.world, &path)
    }
}

fn code(expected: (u16, &str)) -> (u16, String) {
    (expected.0, expected.1.to_owned())
}

fn ids(page: &Value) -> Vec<&str> {
    let items = page["items"].as_array().unwrap().iter();
    items
        .map(|item| item["user_id"].as_str().unwrap())
        .collect()
}

#[test]
fn org_1_a_member_row_has_the_data_of_the_user_and_the_roles() {
    let team = Team::new();
    let expected = json!({
        "user_id": team.admin.user,
        "name": "User 2",
        "email": "user2@example.com",
        "roles": ["admin"],
        "created_at": team.world.now(),
    });
    let one = team.members(&team.member, &format!("/{}", team.admin.user));
    assert_eq!(one.body, expected);
    let list = team.members(&team.member, "");
    assert_eq!(list.body["items"][1], expected);
    assert_eq!(list.body.get("next_cursor"), None);
    let count = team.members(&team.member, "/count");
    assert_eq!(count.body, json!({"count": 3}));
}

#[test]
fn org_1_a_user_who_is_not_a_member_is_not_found() {
    let team = Team::new();
    let eve = team.world.client(9);
    let one = team.members(&team.owner, &format!("/{}", eve.user));
    assert_eq!(one.code(), NOT_FOUND);
    let changed = team.set_roles(&team.owner, &eve, &["member"]);
    assert_eq!(changed, code(NOT_FOUND));
    assert_eq!(team.remove(&team.owner, &eve), code(NOT_FOUND));
}

#[test]
fn org_1_the_list_the_count_and_the_read_do_not_show_a_deleted_member() {
    let team = Team::new();
    team.world.delete_user(&team.admin);
    let list = team.members(&team.owner, "").body;
    let expected = [&team.owner, &team.member].map(|client| client.user.to_string());
    assert_eq!(ids(&list), expected);
    assert_eq!(
        team.members(&team.owner, "/count").body,
        json!({"count": 2})
    );
    let one = team.members(&team.owner, &format!("/{}", team.admin.user));
    assert_eq!(one.code(), NOT_FOUND);
    let changed = team.set_roles(&team.owner, &team.admin, &["member"]);
    assert_eq!(changed, code(NOT_FOUND));
    assert_eq!(team.remove(&team.owner, &team.admin), code(NOT_FOUND));
}

#[test]
fn api_8_the_pages_of_the_members_have_each_member_one_time_with_equal_times() {
    let team = Team::new();
    for n in 10..14 {
        let client = team.world.client(n);
        team.world.join(&team.org, &client, &["member"]);
    }
    let all = team.members(&team.owner, "").body;
    assert_eq!(all["items"].as_array().unwrap().len(), 7);
    let mut seen = Vec::new();
    let mut rest = String::from("?limit=2");
    loop {
        let page = team.members(&team.owner, &rest).body;
        assert!(page.get("count").is_none() && page.get("total").is_none());
        seen.extend(ids(&page).into_iter().map(str::to_owned));
        let Some(cursor) = page["next_cursor"].as_str() else {
            break;
        };
        rest = format!("?limit=2&cursor={cursor}");
    }
    assert_eq!(seen, ids(&all));
    let wrong = team.members(&team.owner, "?cursor=AAAA");
    assert_eq!(wrong.field(), ("cursor", "invalid"));
    let wrong = team.members(&team.owner, "?limit=201");
    assert_eq!(wrong.field(), ("limit", "out_of_range"));
}

#[test]
fn org_4_a_role_change_needs_member_update_and_a_removal_needs_member_delete() {
    let world = World::with(
        |config| {
            config.access = AccessControl::builder()
                .resources(ORGANIZATION_RESOURCES)
                .organization_roles()
                .role("updater", |r| r.allow("member", ["read", "update"]))
                .role("remover", |r| r.allow("member", ["read", "delete"]))
                .build()
                .unwrap();
        },
        |builder| builder,
    );
    let team = Team::in_world(world);
    let (updater, remover) = (team.world.client(4), team.world.client(5));
    team.world.join(&team.org, &updater, &["updater"]);
    team.world.join(&team.org, &remover, &["remover"]);
    let denied = code(DENIED);
    let to: &[&str] = &["updater"];
    assert_eq!(team.set_roles(&team.member, &team.member, to), denied);
    assert_eq!(team.set_roles(&remover, &team.member, to), denied);
    assert_eq!(team.remove(&team.member, &updater), denied);
    assert_eq!(team.remove(&updater, &team.member), denied);
    assert_eq!(team.set_roles(&updater, &team.member, to).0, 200);
    assert_eq!(team.set_roles(&updater, &team.member, &["member"]).0, 200);
    assert_eq!(team.remove(&remover, &team.member).0, 204);
    assert_eq!(team.world.roles(&team.org, &team.member), None);
}

#[test]
fn org_1_a_role_change_of_a_different_member_also_needs_member_read() {
    let world = World::with(
        |config| {
            config.access = AccessControl::builder()
                .resources(ORGANIZATION_RESOURCES)
                .organization_roles()
                .role("guest", |r| r)
                .role("updater", |r| r.allow("member", ["update"]))
                .build()
                .unwrap();
        },
        |builder| builder,
    );
    let team = Team::in_world(world);
    let (updater, guest) = (team.world.client(4), team.world.client(5));
    team.world.join(&team.org, &updater, &["updater"]);
    team.world.join(&team.org, &guest, &["guest"]);
    let count = team.world.organization_events().len();
    // The answer has the email address, also when the roles are the same.
    for roles in [["guest"], ["updater"]] {
        assert_eq!(team.set_roles(&updater, &guest, &roles), code(DENIED));
    }
    team.assert_roles(&guest, &["guest"]);
    assert_eq!(team.world.organization_events().len(), count);
    // Each member can read the row of that same user.
    let own = team.set_roles(&updater, &updater, &["guest", "updater"]);
    assert_eq!(own.0, 200);
}

#[test]
fn org_4_an_administrator_cannot_demote_remove_or_promote_to_owner() {
    let team = Team::new();
    let denied = code(DENIED);
    let set = |member: &Client, roles: &[&str]| team.set_roles(&team.admin, member, roles);
    assert_eq!(set(&team.owner, &["member"]), denied);
    assert_eq!(set(&team.owner, &["admin", "owner"]), denied);
    assert_eq!(team.remove(&team.admin, &team.owner), denied);
    assert_eq!(set(&team.member, &["owner"]), denied);
    assert_eq!(set(&team.member, &["member", "owner"]), denied);
    assert_eq!(set(&team.admin, &["admin", "owner"]), denied);
    team.assert_roles(&team.owner, &["owner"]);
    team.assert_roles(&team.admin, &["admin"]);
    team.assert_roles(&team.member, &["member"]);
    // The roles that the administrator holds are permitted.
    assert_eq!(set(&team.member, &["admin", "member"]).0, 200);
    team.assert_roles(&team.member, &["admin", "member"]);
    assert_eq!(team.remove(&team.admin, &team.member).0, 204);
}

/// The team with a second owner. The role `boss` has all permissions, and the roles `people` and
/// `rest` have all permissions together. The two callers have all permissions, but not the role
/// `owner`.
fn team_with_all_permissions() -> (Team, Client, [Client; 2]) {
    let world = World::with(
        |config| {
            config.access = AccessControl::builder()
                .resources(ORGANIZATION_RESOURCES)
                .organization_roles()
                .role("boss", RoleBuilder::all)
                .role("people", |r| {
                    r.allow("member", ["read", "update", "delete"])
                })
                .role("rest", |r| {
                    r.all().except("member", ["read", "update", "delete"])
                })
                .build()
                .unwrap();
        },
        |builder| builder,
    );
    let team = Team::in_world(world);
    let [second, boss, two_roles] = [4, 5, 6].map(|n| team.world.client(n));
    team.world.join(&team.org, &second, &["owner"]);
    team.world.join(&team.org, &boss, &["boss"]);
    team.world.join(&team.org, &two_roles, &["people", "rest"]);
    (team, second, [boss, two_roles])
}

#[test]
fn org_4_a_role_with_all_permissions_cannot_give_the_role_owner() {
    let (team, _, callers) = team_with_all_permissions();
    for caller in &callers {
        let given = team.set_roles(caller, &team.member, &["member", "owner"]);
        assert_eq!(given, code(DENIED));
        assert_eq!(team.set_roles(caller, caller, &["owner"]), code(DENIED));
        team.assert_roles(&team.member, &["member"]);
        // The caller can give each other role.
        assert_eq!(team.set_roles(caller, &team.member, &["boss"]).0, 200);
        assert_eq!(team.set_roles(caller, &team.member, &["member"]).0, 200);
    }
}

#[test]
fn org_4_a_role_with_all_permissions_cannot_change_an_owner() {
    let (team, second, callers) = team_with_all_permissions();
    for caller in &callers {
        for roles in [&["member"][..], &["admin", "owner"]] {
            assert_eq!(team.set_roles(caller, &second, roles), code(DENIED));
        }
        team.assert_roles(&second, &["owner"]);
    }
}

#[test]
fn org_4_a_role_with_all_permissions_cannot_remove_an_owner() {
    let (team, second, callers) = team_with_all_permissions();
    for caller in &callers {
        assert_eq!(team.remove(caller, &second), code(DENIED));
        team.assert_roles(&second, &["owner"]);
    }
    // Each member can leave. An owner can remove a different owner.
    let [boss, two_roles] = &callers;
    assert_eq!(team.remove(boss, two_roles).0, 204);
    assert_eq!(boss.leave(&team.world, &team.org).status, 204);
    assert_eq!(team.remove(&team.owner, &second).0, 204);
}

#[test]
fn acc_1_a_role_that_the_configuration_does_not_know_cannot_be_given_and_gives_nothing() {
    let team = Team::new();
    let give = |roles: &[&str]| {
        let path = member_path(&team.org, &team.member);
        let body = json!({ "roles": roles });
        team.owner.patch(&team.world, &path, &body)
    };
    assert_eq!(give(&["auditor"]).field(), ("roles", "unknown"));
    assert_eq!(give(&["member", "Owner"]).field(), ("roles", "unknown"));
    assert_eq!(give(&[]).field(), ("roles", "required"));
    team.assert_roles(&team.member, &["member"]);
    // The database can have a role of an older configuration. It gives no permission, and the
    // administrator can replace it.
    let old = team.world.client(4);
    team.world.join(&team.org, &old, &["auditor"]);
    assert_eq!(team.members(&old, "").code(), DENIED);
    assert_eq!(team.set_roles(&team.admin, &old, &["member"]).0, 200);
    assert_eq!(team.members(&old, "").status, 200);
}

#[test]
fn org_4_a_change_of_the_role_owner_must_have_a_fresh_session() {
    let team = Team::new();
    let second = team.world.client(4);
    team.world.join(&team.org, &second, &["owner"]);
    team.world.advance(DAY);
    let stale = code(REAUTHENTICATE);
    let set = |member: &Client, roles: &[&str]| team.set_roles(&team.owner, member, roles);
    assert_eq!(set(&team.member, &["owner"]), stale);
    assert_eq!(set(&second, &["admin"]), stale);
    assert_eq!(set(&team.owner, &["admin"]), stale);
    assert_eq!(team.remove(&team.owner, &second), stale);
    let left = team.owner.leave(&team.world, &team.org);
    assert_eq!(left.code(), REAUTHENTICATE);
    // A change that does not give or remove the role owner does not need one.
    assert_eq!(set(&second, &["admin", "owner"]).0, 200);
    assert_eq!(set(&team.member, &["admin"]).0, 200);
    assert_eq!(team.remove(&team.owner, &team.member).0, 204);
    assert_eq!(team.admin.leave(&team.world, &team.org).status, 204);
    let fresh = team.world.session(team.owner.user, 1);
    assert_eq!(team.set_roles(&fresh, &second, &["admin"]).0, 200);
}

#[test]
fn org_4_the_last_owner_cannot_be_demoted_be_removed_or_leave() {
    let team = Team::new();
    let conflict = code(CONFLICT);
    let demoted = team.set_roles(&team.owner, &team.owner, &["admin"]);
    assert_eq!(demoted, conflict);
    assert_eq!(team.remove(&team.owner, &team.owner), conflict);
    let left = team.owner.leave(&team.world, &team.org);
    assert_eq!(left.code(), CONFLICT);
    team.assert_roles(&team.owner, &["owner"]);
    // After a transfer, the first owner can leave.
    let given = team.set_roles(&team.owner, &team.admin, &["owner"]);
    assert_eq!(given.0, 200);
    assert_eq!(team.owner.leave(&team.world, &team.org).status, 204);
    assert_eq!(team.world.roles(&team.org, &team.owner), None);
    let left = team.admin.leave(&team.world, &team.org);
    assert_eq!(left.code(), CONFLICT);
}

#[test]
fn org_4_a_deleted_owner_does_not_count_as_an_owner() {
    let team = Team::new();
    let second = team.world.client(4);
    team.world.join(&team.org, &second, &["owner"]);
    team.world.delete_user(&second);
    let left = team.owner.leave(&team.world, &team.org);
    assert_eq!(left.code(), CONFLICT);
}

#[test]
fn org_4_a_caller_who_loses_a_role_between_the_read_and_the_write_changes_nothing() {
    for removes in [false, true] {
        let team = Team::new();
        let (id, admin) = (team.org.parse().unwrap(), team.admin.user);
        team.world
            .before_write(move |store| store.replace_roles(id, admin, &["member"]));
        let answer = if removes {
            team.remove(&team.admin, &team.member)
        } else {
            team.set_roles(&team.admin, &team.member, &["admin"])
        };
        assert_eq!(answer, code(DENIED));
        team.assert_roles(&team.member, &["member"]);
    }
}

#[test]
fn org_4_a_member_who_becomes_an_owner_before_the_write_stays() {
    let team = Team::new();
    let (id, member) = (team.org.parse().unwrap(), team.member.user);
    team.world
        .before_write(move |store| store.replace_roles(id, member, &["owner"]));
    // The administrator could remove the member, but not the owner.
    assert_eq!(team.remove(&team.admin, &team.member), code(DENIED));
    team.assert_roles(&team.member, &["owner"]);
}

#[test]
fn org_4_a_change_that_meets_one_different_change_completes_with_the_new_roles() {
    let team = Team::new();
    let (id, member) = (team.org.parse().unwrap(), team.member.user);
    let mut first = true;
    team.world.before_write(move |store| {
        if core::mem::take(&mut first) {
            store.replace_roles(id, member, &["admin", "member"]);
        }
    });
    assert_eq!(team.remove(&team.admin, &team.member).0, 204);
}

#[test]
fn org_4_a_change_that_always_meets_a_different_change_gives_conflict() {
    let team = Team::new();
    let (id, member) = (
        team.org.parse::<OrganizationId>().unwrap(),
        team.member.user,
    );
    let mut turn = false;
    team.world.before_write(move |store| {
        turn = !turn;
        let roles: &[&str] = if turn { &["admin"] } else { &["member"] };
        store.replace_roles(id, member, roles);
    });
    assert_eq!(team.remove(&team.owner, &team.member), code(CONFLICT));
}

#[test]
fn plt_2_the_events_have_the_organization_as_the_subject_and_the_member_as_the_payload() {
    let team = Team::new();
    let path = format!("/v1/organizations/{}", team.org);
    let changed = team
        .owner
        .patch(&team.world, &path, &json!({"name": "Secret name"}));
    assert_eq!(changed.status, 200);
    assert_eq!(team.set_roles(&team.owner, &team.member, &["admin"]).0, 200);
    // The same roles are not a change.
    assert_eq!(team.set_roles(&team.owner, &team.member, &["admin"]).0, 200);
    assert_eq!(team.remove(&team.owner, &team.member).0, 204);
    assert_eq!(team.admin.leave(&team.world, &team.org).status, 204);
    assert_eq!(team.owner.delete(&team.world, &path).status, 204);
    let events = team.world.organization_events();
    let of = |client: &Client| MemberChange {
        user_id: client.user,
    };
    let (owner, admin) = (Actor::User(team.owner.user), Actor::User(team.admin.user));
    let expected = [
        (EventKind::OrganizationCreated, owner),
        (EventKind::MemberAdded(of(&team.owner)), owner),
        (EventKind::OrganizationChanged, owner),
        (EventKind::MemberRolesChanged(of(&team.member)), owner),
        (EventKind::MemberRemoved(of(&team.member)), owner),
        (EventKind::MemberRemoved(of(&team.admin)), admin),
        (EventKind::OrganizationDeleted, owner),
    ];
    let found = events.iter().map(|event| (event.kind.clone(), event.actor));
    assert_eq!(found.collect::<Vec<_>>(), expected);
    let subject = Principal::from(team.org.parse::<OrganizationId>().unwrap());
    for event in &events {
        assert_eq!(event.subject, Some(subject.clone()));
        let text = serde_json::to_string(&event.kind).unwrap();
        assert!(!text.contains("Secret") && !text.contains('@'), "{text}");
    }
    assert_eq!(
        serde_json::to_value(&events[3].kind).unwrap(),
        json!({"member_roles_changed": {"user_id": team.member.user}})
    );
}
