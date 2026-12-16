//! The server-side functions, the maintenance call, the deletion of a user and the preferred
//! organization (ORG-2, ORG-4, STO-9, STO-19).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;

use pqauth_core::contracts::KeyAction;
use pqauth_core::deletion::CountedPlan;
use pqauth_core::events::{Actor, EventKind, Outcome, Principal};
use pqauth_core::{AuthError, Caller, ConfigProblem, Cx, ErrorCode};
use pqauth_organizations::{AuthOrganizations as _, OrganizationsConfig, OrganizationsFeature};
use pqauth_testkit::{TestPorts, now_or_never};
use pqauth_types::{OrganizationId, PrincipalId, Timestamp};
use serde_json::json;
use world::{CONFLICT, Client, DAY, NOT_FOUND, World};

const PREFERRED: &str = "/v1/session/organization";

fn run<T>(future: impl Future<Output = Result<T, AuthError>>) -> Result<T, ErrorCode> {
    now_or_never(future).unwrap().map_err(|error| error.code())
}

fn id(org: &str) -> OrganizationId {
    org.parse().unwrap()
}

fn path(org: &str) -> String {
    format!("/v1/organizations/{org}")
}

/// Gives the kinds of the last events with the outcome, and makes sure of the subject.
fn last_events(world: &World, org: &str, count: usize) -> Vec<(EventKind, Outcome)> {
    let events = world.events.events();
    let last = &events[events.len() - count..];
    for event in last {
        assert_eq!(event.subject, Some(Principal::from(id(org))));
        assert_eq!(event.actor, Actor::System);
    }
    last.iter()
        .map(|event| (event.kind.clone(), event.outcome))
        .collect()
}

#[test]
fn sto_19_the_application_deletes_restores_and_purges_an_organization() {
    let world = World::new();
    let ada = world.client(1);
    let org = ada.create(&world, "example");
    let organizations = world.auth.organizations();
    assert_eq!(
        run(organizations.plan_purge(id(&org))),
        Err(ErrorCode::Conflict)
    );
    assert_eq!(
        run(organizations.restore(id(&org))),
        Err(ErrorCode::NotFound)
    );
    assert_eq!(run(organizations.delete(id(&org))), Ok(()));
    assert_eq!(
        run(organizations.delete(id(&org))),
        Err(ErrorCode::NotFound)
    );
    assert_eq!(ada.get(&world, &path(&org)).code(), NOT_FOUND);
    assert_eq!(run(organizations.restore(id(&org))), Ok(()));
    assert_eq!(ada.get(&world, &path(&org)).status, 200);
    assert_eq!(run(organizations.delete(id(&org))), Ok(()));
    let plan = run(organizations.plan_purge(id(&org))).unwrap();
    assert_eq!(plan.organization(), id(&org));
    assert_eq!(plan.made_at(), world.now());
    let rows = |table: &str| {
        let mut rows = plan.rows().iter().filter(|rows| rows.table == table);
        rows.next().unwrap().rows
    };
    assert_eq!(rows("pqauth_organizations"), 1);
    assert_eq!(rows("pqauth_memberships"), 1);
    assert_eq!(rows("pqauth_membership_roles"), 1);
    assert_eq!(run(organizations.purge(plan.clone())), Ok(()));
    let done = [
        EventKind::OrganizationDeleted,
        EventKind::OrganizationRestored,
        EventKind::OrganizationDeleted,
        EventKind::OrganizationPurged,
    ]
    .map(|kind| (kind, Outcome::Success));
    assert_eq!(last_events(&world, &org, 4), done);
    assert_eq!(run(organizations.purge(plan)), Err(ErrorCode::NotFound));
    assert_eq!(
        run(organizations.plan_purge(id(&org))),
        Err(ErrorCode::NotFound)
    );
    assert_eq!(
        run(organizations.restore(id(&org))),
        Err(ErrorCode::NotFound)
    );
    // ORG-4: the slug is free after the purge.
    ada.create(&world, "example");
}

#[test]
fn sto_19_a_plan_is_correct_for_5_minutes_and_not_after_a_restore() {
    let world = World::new();
    let ada = world.client(1);
    let org = ada.create(&world, "example");
    let organizations = world.auth.organizations();
    run(organizations.delete(id(&org))).unwrap();
    let plan = run(organizations.plan_purge(id(&org))).unwrap();
    world.advance(301);
    let late = run(organizations.purge(plan));
    assert_eq!(late, Err(ErrorCode::Conflict));
    let plan = run(organizations.plan_purge(id(&org))).unwrap();
    world.advance(300);
    run(organizations.restore(id(&org))).unwrap();
    let restored = run(organizations.purge(plan));
    assert_eq!(restored, Err(ErrorCode::NotFound));
    assert_eq!(ada.get(&world, &path(&org)).status, 200);
}

/// The admin feature uses the contract of the kernel. The events have the actor of the context.
#[test]
fn adm_4_the_contract_restores_and_purges_an_organization_with_a_returned_plan() {
    let world = World::new();
    let ada = world.client(1);
    let org = ada.create(&world, "example");
    let contract = world.auth.contracts().deleted_organizations().unwrap();
    let admin = pqauth_testkit::fixtures::user_id(1);
    let cx = Cx::administrator(&Cx::new(&world.auth, Caller::default()), admin);
    let plan = || run(contract.plan_purge(&cx, id(&org)));
    assert_eq!(plan().err(), Some(ErrorCode::Conflict));
    let empty = CountedPlan {
        made_at: world.now(),
        rows: Vec::new(),
    };
    let purge = |plan: &CountedPlan| run(contract.purge(&cx, id(&org), plan));
    assert_eq!(purge(&empty), Err(ErrorCode::Conflict));
    assert_eq!(
        run(contract.restore(&cx, id(&org))),
        Err(ErrorCode::NotFound)
    );
    let delete = || run(world.auth.organizations().delete(id(&org)));
    assert_eq!(delete(), Ok(()));
    assert_eq!(run(contract.restore(&cx, id(&org))), Ok(()));
    assert_eq!(delete(), Ok(()));
    let good = plan().unwrap();
    assert!(!good.rows.is_empty());
    let mut changed = good.clone();
    changed.rows[0].1 += 1;
    assert_eq!(purge(&changed), Err(ErrorCode::Conflict));
    let mut early = good.clone();
    early.made_at = Timestamp::from_unix_micros(world.now().unix_micros() + 1).unwrap();
    assert_eq!(purge(&early), Err(ErrorCode::Conflict));
    world.advance(300);
    assert_eq!(purge(&good), Ok(()));
    assert_eq!(purge(&good), Err(ErrorCode::NotFound));
    let mut events = world.events.events();
    events.retain(|event| event.actor == Actor::Administrator(admin));
    let kinds: Vec<_> = events.into_iter().map(|event| event.kind).collect();
    let expected = [
        EventKind::OrganizationRestored,
        EventKind::OrganizationPurged,
    ];
    assert_eq!(kinds, expected);
}

#[test]
fn adm_4_a_returned_plan_of_an_organization_stops_after_5_minutes() {
    let world = World::new();
    let org = world.client(1).create(&world, "example");
    assert_eq!(run(world.auth.organizations().delete(id(&org))), Ok(()));
    let contract = world.auth.contracts().deleted_organizations().unwrap();
    let cx = Cx::system(&world.auth);
    let plan = run(contract.plan_purge(&cx, id(&org))).unwrap();
    world.advance(301);
    let late = run(contract.purge(&cx, id(&org), &plan));
    assert_eq!(late, Err(ErrorCode::Conflict));
}

#[test]
fn sto_19_a_row_of_the_application_stops_the_purge() {
    let world = World::new();
    let ada = world.client(1);
    let org = ada.create(&world, "example");
    let organizations = world.auth.organizations();
    run(organizations.delete(id(&org))).unwrap();
    let principal = PrincipalId::from(id(&org));
    world.ports.store.add_restricting_row(principal);
    let plan = run(organizations.plan_purge(id(&org))).unwrap();
    let held = run(organizations.purge(plan));
    assert_eq!(held, Err(ErrorCode::Conflict));
    assert_eq!(run(organizations.restore(id(&org))), Ok(()));
}

#[test]
fn sto_19_without_the_feature_each_function_gives_unavailable() {
    let ports = TestPorts::new();
    let auth = pqauth_testkit::builder(&ports).unwrap().build().unwrap();
    let org = OrganizationId::new(Timestamp::from_unix_micros(0).unwrap(), [1; 10]).unwrap();
    let deleted = run(auth.organizations().delete(org));
    assert_eq!(deleted, Err(ErrorCode::Unavailable));
}

#[test]
fn sto_9_the_maintenance_call_purges_the_organizations_past_the_retention_time() {
    let retention = Duration::from_secs(30 * DAY);
    let world = World::with(|_| {}, |builder| builder.retention_time(retention));
    let ada = world.client(1);
    let [old, held, new, active] =
        ["old", "held", "new", "active"].map(|slug| ada.create(&world, &format!("slug-{slug}")));
    let organizations = world.auth.organizations();
    run(organizations.delete(id(&held))).unwrap();
    world
        .ports
        .store
        .add_restricting_row(PrincipalId::from(id(&held)));
    run(organizations.delete(id(&old))).unwrap();
    world.advance(30 * DAY);
    run(organizations.delete(id(&new))).unwrap();
    // The time of the deletion must be before the limit.
    run(world.auth.maintenance()).unwrap();
    assert!(run(organizations.plan_purge(id(&old))).is_ok());
    world.advance(1);
    run(world.auth.maintenance()).unwrap();
    let gone = run(organizations.plan_purge(id(&old)));
    assert_eq!(gone, Err(ErrorCode::NotFound));
    // One organization that stays does not stop the purge of the others, and gives an alert.
    assert!(run(organizations.plan_purge(id(&held))).is_ok());
    assert!(run(organizations.plan_purge(id(&new))).is_ok());
    let events = world.events.events();
    let of = |org: &str| {
        let subject = Some(Principal::from(id(org)));
        let mut events = events.iter().filter(|event| event.subject == subject);
        let last = events.next_back().unwrap();
        assert_eq!(last.actor, Actor::System);
        (last.kind.clone(), last.outcome)
    };
    assert_eq!(of(&old), (EventKind::OrganizationPurged, Outcome::Success));
    assert_eq!(of(&held), (EventKind::PurgeBlocked, Outcome::Failure));
    assert_eq!(ada.get(&world, &path(&active)).status, 200);
}

#[test]
fn sto_9_without_a_retention_time_the_maintenance_call_purges_no_organization() {
    let world = World::new();
    let ada = world.client(1);
    let org = ada.create(&world, "example");
    run(world.auth.organizations().delete(id(&org))).unwrap();
    world.advance(10_000 * DAY);
    run(world.auth.maintenance()).unwrap();
    assert!(run(world.auth.organizations().plan_purge(id(&org))).is_ok());
}

#[test]
fn sto_9_a_database_error_stops_the_purge_with_an_error() {
    let retention = Duration::from_secs(DAY);
    let world = World::with(|_| {}, |builder| builder.retention_time(retention));
    let ada = world.client(1);
    let org = ada.create(&world, "example");
    run(world.auth.organizations().delete(id(&org))).unwrap();
    let principal = PrincipalId::from(id(&org));
    world.ports.store.add_unavailable_purge(principal);
    world.advance(2 * DAY);
    assert_eq!(run(world.auth.maintenance()), Err(ErrorCode::Internal));
}

#[test]
fn org_4_the_last_owner_of_an_active_organization_cannot_be_deleted() {
    let world = World::new();
    let (ada, bob) = (world.client(1), world.client(2));
    let org = ada.create(&world, "example");
    world.join(&org, &bob, &["admin"]);
    let users = world.auth.users();
    let count = world.events.events().len();
    assert_eq!(run(users.delete(ada.user)), Err(ErrorCode::Conflict));
    // The batch wrote nothing: the session operates, and there is no event.
    assert_eq!(ada.get(&world, &path(&org)).status, 200);
    assert_eq!(world.events.events().len(), count);
    let transfer = ada.set_roles(&world, &org, &bob, &["owner"]);
    assert_eq!(transfer.status, 200);
    assert_eq!(run(users.delete(ada.user)), Ok(()));
    assert_eq!(bob.leave(&world, &org).code(), CONFLICT);
    assert_eq!(run(users.restore(ada.user)), Ok(()));
    assert_eq!(bob.leave(&world, &org).status, 204);
}

#[test]
fn org_4_a_deleted_organization_does_not_come_back_with_no_active_owner() {
    let world = World::new();
    let ada = world.client(1);
    let org = ada.create(&world, "example");
    let organizations = world.auth.organizations();
    run(organizations.delete(id(&org))).unwrap();
    assert_eq!(run(world.auth.users().delete(ada.user)), Ok(()));
    let refused = run(organizations.restore(id(&org)));
    assert_eq!(refused, Err(ErrorCode::Conflict));
    assert_eq!(run(world.auth.users().restore(ada.user)), Ok(()));
    assert_eq!(run(organizations.restore(id(&org))), Ok(()));
}

fn preferred(world: &World, client: &Client) -> Option<String> {
    let body = client.get(world, "/v1/session").body;
    assert_eq!(body["session"]["id"], client.session.to_string());
    let shown = body.get("preferred_organization_id");
    let shown = shown.map(|id| id.as_str().unwrap().to_owned());
    let api = run(world.auth.organizations().preferred(client.session)).unwrap();
    assert_eq!(shown, api.map(|id| id.to_string()));
    shown
}

#[test]
fn org_2_a_session_keeps_its_preferred_organization() {
    let world = World::new();
    let ada = world.client(1);
    let org = ada.create(&world, "example");
    let other = ada.create(&world, "other");
    assert_eq!(preferred(&world, &ada), None);
    let prefer = |org: &str| ada.put(&world, PREFERRED, &json!({"organization_id": org}));
    assert_eq!(prefer(&org).status, 204);
    assert_eq!(preferred(&world, &ada), Some(org.clone()));
    assert_eq!(prefer(&other).status, 204);
    assert_eq!(preferred(&world, &ada), Some(other));
    // A different session of the same user has its own value.
    let second = world.session(ada.user, 9);
    assert_eq!(preferred(&world, &second), None);
    assert_eq!(prefer("x").code(), (400, "malformed_request"));
    assert_eq!(ada.delete(&world, PREFERRED).status, 204);
    assert_eq!(ada.delete(&world, PREFERRED).status, 204);
    assert_eq!(preferred(&world, &ada), None);
}

#[test]
fn org_2_the_session_does_not_show_the_preferred_organization_after_the_member_leaves() {
    let world = World::new();
    let (ada, bob) = (world.client(1), world.client(2));
    let org = ada.create(&world, "example");
    world.join(&org, &bob, &["member"]);
    let body = json!({ "organization_id": org });
    assert_eq!(bob.put(&world, PREFERRED, &body).status, 204);
    assert_eq!(preferred(&world, &bob), Some(org.clone()));
    run(world.auth.organizations().delete(id(&org))).unwrap();
    assert_eq!(preferred(&world, &bob), None);
    run(world.auth.organizations().restore(id(&org))).unwrap();
    assert_eq!(preferred(&world, &bob), Some(org.clone()));
    assert_eq!(bob.leave(&world, &org).status, 204);
    assert_eq!(preferred(&world, &bob), None);
    assert_eq!(bob.put(&world, PREFERRED, &body).code(), NOT_FOUND);
}

#[test]
fn org_2_no_permission_check_uses_the_preferred_organization() {
    let world = World::new();
    let (ada, bob) = (world.client(1), world.client(2));
    let of_ada = ada.create(&world, "example");
    let of_bob = bob.create(&world, "other");
    let body = json!({ "organization_id": of_bob });
    assert_eq!(bob.put(&world, PREFERRED, &body).status, 204);
    assert_eq!(bob.get(&world, &path(&of_ada)).code(), NOT_FOUND);
    world.join(&of_ada, &bob, &["member"]);
    let refused = bob.patch(&world, &path(&of_ada), &json!({"name": "New"}));
    assert_eq!(refused.code(), world::DENIED);
}

/// The roles can change between the answer of `can_manage` and the answer of `grantable`. The
/// second answer must thus examine the permission for the action and the scopes together.
#[test]
fn aky_3_a_member_without_the_permission_for_the_action_gives_no_scope() {
    let world = World::new();
    let (ada, bob) = (world.client(1), world.client(2));
    let org = ada.create(&world, "example");
    world.join(&org, &bob, &["admin"]);
    let owner = Principal::from(id(&org));
    let policy = world.auth.contracts().policy_of(&owner.kind).unwrap();
    let cx = Cx::system(&world.auth);
    let scopes = [String::from("member:read")];
    for action in [KeyAction::Create, KeyAction::Update] {
        let manages = || run(policy.can_manage(&cx, bob.user, &owner, action));
        let granted = || run(policy.grantable(&cx, bob.user, &owner, action, &scopes));
        let replace = |roles: &[&str]| {
            let store = &world.ports.store;
            store.replace_roles(id(&org), bob.user, roles);
        };
        replace(&["admin"]);
        assert_eq!(manages(), Ok(true));
        assert_eq!(granted(), Ok(scopes.to_vec()));
        // The role member has the scope, but it has no permission for the keys.
        replace(&["member"]);
        assert_eq!(granted(), Ok(Vec::new()));
    }
}

#[test]
fn arc_10_the_builder_gives_the_problems_of_the_configuration() {
    let ports = TestPorts::new();
    let mut config = OrganizationsConfig::default();
    config.max_owned = 0;
    let feature = OrganizationsFeature::new(config, ports.store.clone());
    let builder = pqauth_testkit::builder(&ports).unwrap().feature(feature);
    let error = builder.build().err().unwrap();
    let problem = ConfigProblem::SettingOutOfRange {
        feature: pqauth_core::feature::FeatureId::Organizations,
        setting: "max_owned",
    };
    assert!(error.problems().contains(&problem), "{error:?}");
}
