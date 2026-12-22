//! The other actions of an administrator: the second factors, the sessions, the deletion, the
//! restore and the purge of a user and of an organization (ADM-4, STO-19, SES-6, TFA-4).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use http::Method;
use pqauth_admin::{
    AdminConfig, AdminFeature, AuthAdmin as _, PlanOrganizationPurge, PurgeOrganization,
    RestoreOrganization,
};
use pqauth_core::events::{Actor, AuditEvent, EventKind};
use pqauth_core::feature::{FeatureId, RawInput};
use pqauth_core::hooks::{HookDecision, HookError, Hooks, Refusal};
use pqauth_core::operation::Operation as _;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::RateClass;
use pqauth_core::user::User;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_organizations::AuthOrganizations as _;
use pqauth_testkit::{TestPorts, fixtures, now_or_never};
use pqauth_types::{PrincipalId, Timestamp, UserId};
use serde_json::{Value, json};
use world::{
    AdminRoute, Answer, Browser, CONFLICT, DENIED, DONE, NOT_FOUND, PASSWORD, Proof, State, World,
    organization_id, user_path,
};

fn run<T>(call: impl Future<Output = Result<T, AuthError>>) -> Result<T, ErrorCode> {
    now_or_never(call).unwrap().map_err(|error| error.code())
}

fn admin() -> (World, Browser, UserId) {
    let world = World::new();
    let admin = world.administrator(1, &["admin"]);
    let user = world.user(2);
    (world, admin, user)
}

/// Calls the route with the last part `rest` on the user `user`, with no body.
fn delete(world: &World, browser: &mut Browser, user: UserId, rest: &str) -> Answer {
    let path = format!("{}{rest}", user_path(user));
    browser.send(world, &Method::DELETE, &path, &json!({}))
}

fn post(world: &World, browser: &mut Browser, user: UserId, rest: &str, body: &Value) -> Answer {
    browser.post(world, &format!("{}{rest}", user_path(user)), body)
}

fn organization_path(rest: &str) -> String {
    format!("/v1/admin/organizations/{}{rest}", organization_id())
}

/// Gives the events after the first `before` events, and makes sure that the actor of each one is
/// the administrator `admin` (ADM-4, PLT-2).
fn events_of(world: &World, before: usize, admin: UserId) -> Vec<AuditEvent> {
    let events = world.events.events().split_off(before);
    for event in &events {
        assert_eq!(event.actor, Actor::Administrator(admin), "{event:?}");
    }
    events
}

fn is_signed_in(world: &World, browser: &mut Browser) -> bool {
    browser.is_signed_in(world)
}

/// The routes on one user which are not a batch of the admin feature: each action of ADM-4.
fn other_actions(user: UserId) -> Vec<AdminRoute> {
    let mut routes = world::routes(user);
    routes.retain(|route| {
        let batch = matches!(route.permission, "update" | "set_role" | "ban");
        route.changes && route.target == Some(user.to_string()) && !batch
    });
    assert_eq!(routes.len(), 7);
    routes
}

#[test]
fn adm_4_support_cannot_do_an_action_on_an_administrator_with_more_permissions() {
    for n in 0..7 {
        let world = World::new();
        let user = world.user(2);
        let route = &other_actions(user)[n];
        let mut desk = world.administrator(1, &["desk"]);
        // `desk` holds each permission of `sessions`, but not of `identity` and `admin`.
        for (roles, permitted) in [
            (&["admin"][..], false),
            (&["sessions", "identity"][..], false),
            (&["sessions"][..], true),
        ] {
            let mut body = world.ready(route);
            if route.state == State::Deleted {
                // The roles that the deleted user had count.
                world.restore(user);
                world.give(user, roles);
                world.delete(user);
                body = world.body(route);
            } else {
                world.give(user, roles);
            }
            let before = (world.stored(user), world.events.events().len());
            let messages = world.messages().len();
            let answer = desk.send(&world, &route.method, &route.path, &body);
            let name = format!("{} {} {roles:?}", route.method, route.path);
            if permitted {
                assert_eq!(answer.status, route.status, "{name}: {answer:?}");
            } else {
                assert_eq!(answer.code(), DENIED, "{name}");
                let after = (world.stored(user), world.events.events().len());
                assert_eq!(after, before, "{name}");
                assert_eq!(world.messages().len(), messages, "{name}");
            }
        }
    }
}

#[test]
fn adm_4_an_administrator_cannot_do_a_destructive_action_on_the_own_account() {
    for n in 0..7 {
        let world = World::new();
        let mut admin = world.administrator(1, &["admin"]);
        let own = admin.user;
        let route = &other_actions(own)[n];
        let body = json!({"made_at": world.now(), "rows": []});
        let answer = admin.send(&world, &route.method, &route.path, &body);
        // Administrators can send a link to themselves and can revoke their own sessions.
        let permitted =
            route.permission == "reset_password" || (route.resource == "session" && route.changes);
        if permitted {
            assert_eq!(answer.code(), DONE, "{}", route.path);
        } else {
            assert_eq!(answer.code(), CONFLICT, "{} {}", route.method, route.path);
        }
        assert_eq!(world.stored(own).deleted_at, None);
    }
}

#[test]
fn adm_4_ses_6_the_revocation_of_the_own_sessions_signs_the_browser_out() {
    let (world, mut admin, _) = admin();
    let own = admin.user;
    assert_eq!(delete(&world, &mut admin, own, "/sessions").code(), DONE);
    assert_eq!(world.ports.store.session_count(own), 0);
    assert!(!is_signed_in(&world, &mut admin));
}

#[test]
fn adm_4_tfa_4_the_factor_reset_removes_the_factors_and_keeps_the_sessions() {
    let (world, mut admin, user) = admin();
    world.enroll(user);
    let mut browser = world.session(user, Proof::One);
    let before = world.events.events().len();
    let enrolled = world.messages().len();
    assert_eq!(delete(&world, &mut admin, user, "/factors").code(), DONE);
    let details = run(world.auth.admin().get(user)).unwrap();
    assert!(!details.second_factor);
    assert!(is_signed_in(&world, &mut browser));
    let events = events_of(&world, before, admin.user);
    let removed = events
        .iter()
        .find(|event| matches!(event.kind, EventKind::SecondFactorRemoved));
    assert_eq!(removed.unwrap().subject, Some(user.into()));
    // The user gets the notice. It does not show the address of the administrator.
    let messages = world.messages().split_off(enrolled);
    assert_eq!(messages.len(), 1);
    assert!(!format!("{messages:?}").contains("192.0.2.10"));
}

#[test]
fn adm_4_ses_6_the_list_of_the_sessions_has_the_data_that_the_user_sees() {
    let (world, mut admin, user) = admin();
    let mut browser = world.session(user, Proof::Totp);
    let path = format!("{}/sessions", user_path(user));
    let list = admin.get(&world, &path);
    assert_eq!(list.status, 200, "{list:?}");
    let items = list.body["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["current"], json!(false));
    let mut own = browser.get(&world, "/v1/sessions").body;
    assert_eq!(own["items"][0]["current"], json!(true));
    own["items"][0]["current"] = json!(false);
    assert_eq!(list.body, own);
    // The own session of the administrator is the current one.
    let path = format!("{}/sessions", user_path(admin.user));
    let list = admin.get(&world, &path);
    assert_eq!(list.body["items"][0]["current"], json!(true));
    let unknown = format!("{}/sessions", user_path(fixtures::user_id(99)));
    assert_eq!(admin.get(&world, &unknown).code(), NOT_FOUND);
    world.delete(user);
    let path = format!("{}/sessions", user_path(user));
    assert_eq!(admin.get(&world, &path).body, json!({"items": []}));
}

#[test]
fn adm_4_the_revocation_ends_the_sessions_and_the_open_sign_ins_and_keeps_the_devices() {
    let (world, mut admin, user) = admin();
    world.enroll(user);
    let mut session = world.session(user, Proof::Totp);
    let mut waits = world.known_browser(user);
    let body = json!({"email": "user2@example.com", "password": PASSWORD});
    let open = waits.post(&world, "/v1/sign-in/password", &body);
    assert_eq!(open.body["status"], "challenge_required", "{open:?}");
    let sessions = world.ports.store.session_count(user);
    let before = world.events.events().len();
    assert_eq!(delete(&world, &mut admin, user, "/sessions").code(), DONE);
    assert!(!is_signed_in(&world, &mut session));
    let events = events_of(&world, before, admin.user);
    // PLT-2: one event for each session, and then one event for the action.
    let (last, events) = events.split_last().unwrap();
    assert_eq!(last.kind, EventKind::UserSessionsRevoked);
    assert_eq!(events.len(), sessions);
    let revoked = |event: &AuditEvent| matches!(event.kind, EventKind::SessionRevoked(_));
    assert!(events.iter().all(revoked), "{events:?}");
    let id = open.body["challenge"]["id"].as_str().unwrap();
    let body = json!({"method": "totp", "code": "000000"});
    let answer = waits.post(&world, &format!("/v1/challenges/{id}/verify"), &body);
    assert_eq!(answer.code(), (410, "challenge_consumed"), "{answer:?}");
    // The device stays known. Thus the next sign-in asks only for the second factor.
    let body = json!({"email": "user2@example.com", "password": PASSWORD});
    let again = waits.post(&world, "/v1/sign-in/password", &body);
    let methods = &again.body["challenge"]["methods"];
    assert!(methods.as_array().unwrap().contains(&json!("totp")));
}

#[test]
fn adm_4_sto_19_the_deletion_and_the_restore_have_the_administrator_as_the_actor() {
    let (world, mut admin, user) = admin();
    let mut browser = world.session(user, Proof::One);
    let before = world.events.events().len();
    assert_eq!(delete(&world, &mut admin, user, "").code(), DONE);
    assert!(world.stored(user).deleted_at.is_some());
    assert!(!is_signed_in(&world, &mut browser));
    let again = delete(&world, &mut admin, user, "");
    assert_eq!(again.code(), NOT_FOUND);
    let none = json!({});
    let restored = post(&world, &mut admin, user, "/restore", &none);
    assert_eq!(restored.code(), DONE);
    assert_eq!(world.stored(user).deleted_at, None);
    let again = post(&world, &mut admin, user, "/restore", &none);
    assert_eq!(again.code(), NOT_FOUND);
    let events = events_of(&world, before, admin.user);
    let deleted = events
        .iter()
        .any(|event| matches!(event.kind, EventKind::UserDeleted));
    let restored = events
        .iter()
        .any(|event| matches!(event.kind, EventKind::UserRestored));
    assert!(deleted && restored, "{events:?}");
}

#[test]
fn adm_4_an_unknown_user_gives_not_found_and_a_text_that_is_no_identifier_gives_an_error() {
    let (world, mut admin, _) = admin();
    let unknown = fixtures::user_id(99);
    for route in other_actions(unknown) {
        let body = json!({"made_at": world.now(), "rows": []});
        let answer = admin.send(&world, &route.method, &route.path, &body);
        assert_eq!(answer.code(), NOT_FOUND, "{} {}", route.method, route.path);
        let path = route.path.replace(&unknown.to_string(), "x");
        let answer = admin.send(&world, &route.method, &path, &body);
        assert_eq!(answer.code(), (400, "malformed_request"), "{path}");
    }
}

/// Deletes `user` and gives the plan of the route.
fn plan(world: &World, admin: &mut Browser, user: UserId) -> Value {
    assert_eq!(delete(world, admin, user, "").code(), DONE);
    let plan = post(world, admin, user, "/purge-plan", &json!({}));
    assert_eq!(plan.status, 200, "{plan:?}");
    plan.body
}

#[test]
fn adm_4_sto_19_the_plan_shows_the_rows_and_the_purge_deletes_them() {
    let (world, mut admin, user) = admin();
    let plan = plan(&world, &mut admin, user);
    assert_eq!(plan["made_at"], json!(world.now()));
    let rows = plan["rows"].as_array().unwrap();
    let users = rows.iter().find(|row| row["table"] == "pqauth_users");
    assert_eq!(users.unwrap()["rows"], 1, "{plan}");
    let before = world.events.events().len();
    let purged = post(&world, &mut admin, user, "/purge", &plan);
    assert_eq!(purged.code(), DONE);
    assert_eq!(
        run(world.auth.admin().get(user)).unwrap_err(),
        ErrorCode::NotFound
    );
    let events = events_of(&world, before, admin.user);
    assert_eq!(events.len(), 1);
    assert!(matches!(events[0].kind, EventKind::UserPurged));
    let again = post(&world, &mut admin, user, "/purge", &plan);
    assert_eq!(again.code(), NOT_FOUND);
}

#[test]
fn adm_4_the_purge_refuses_a_plan_that_is_too_old_that_is_in_the_future_or_that_changed() {
    let (world, mut admin, user) = admin();
    let plan = plan(&world, &mut admin, user);
    let purge = |admin: &mut Browser, body: &Value| {
        let answer = post(&world, admin, user, "/purge", body);
        (answer.status, answer.code().1.to_owned())
    };
    let conflict = (409, String::from("conflict"));
    let change = |change: fn(&mut Value)| {
        let mut plan = plan.clone();
        change(&mut plan);
        plan
    };
    let mut future = plan.clone();
    future["made_at"] = json!(world.at(1));
    let more = change(|plan| plan["rows"][0]["rows"] = json!(99));
    let name = change(|plan| plan["rows"][0]["table"] = json!("other"));
    let fewer = change(|plan| drop(plan["rows"].as_array_mut().unwrap().pop()));
    for body in [&future, &more, &name, &fewer] {
        assert_eq!(purge(&mut admin, body), conflict, "{body}");
    }
    // The life of a plan is 5 minutes.
    world.advance(301);
    assert_eq!(purge(&mut admin, &plan), conflict);
    assert!(world.stored(user).deleted_at.is_some());
    let new = post(&world, &mut admin, user, "/purge-plan", &json!({})).body;
    world.advance(300);
    assert_eq!(purge(&mut admin, &new), (204, String::new()));
}

#[test]
fn adm_4_sto_19_the_purge_of_an_active_user_gives_conflict() {
    let (world, mut admin, user) = admin();
    let planned = post(&world, &mut admin, user, "/purge-plan", &json!({}));
    assert_eq!(planned.code(), CONFLICT);
    let plan = plan(&world, &mut admin, user);
    world.restore(user);
    let purged = post(&world, &mut admin, user, "/purge", &plan);
    assert_eq!(purged.code(), CONFLICT);
    assert_eq!(world.stored(user).deleted_at, None);
}

#[test]
fn adm_4_sto_19_a_row_of_the_application_stops_the_purge() {
    let (world, mut admin, user) = admin();
    let plan = plan(&world, &mut admin, user);
    let store = &world.ports.store;
    store.add_restricting_row(PrincipalId::from(user));
    let purged = post(&world, &mut admin, user, "/purge", &plan);
    assert_eq!(purged.code(), CONFLICT);
    assert!(world.stored(user).deleted_at.is_some());
}

/// A hook that stops a deletion and a purge.
struct NoDeletion;

impl Hooks for NoDeletion {
    fn user_deleting<'a>(
        &'a self,
        _user: &'a User,
    ) -> BoxFuture<'a, Result<HookDecision, HookError>> {
        Box::pin(async {
            Ok(HookDecision::Refuse(Refusal::PermissionDenied(
                "No deletion.".into(),
            )))
        })
    }
    fn user_purging(&self, _user: UserId) -> BoxFuture<'_, Result<HookDecision, HookError>> {
        Box::pin(async {
            Ok(HookDecision::Refuse(Refusal::PermissionDenied(
                "No purge.".into(),
            )))
        })
    }
}

#[test]
fn adm_4_arc_8_the_hooks_of_a_deletion_and_a_purge_run() {
    let world = World::with_builder(|builder| builder.hooks(NoDeletion));
    let mut admin = world.administrator(1, &["admin"]);
    let user = world.user(2);
    // A usual refusal also gives `permission_denied`. Thus the detail shows the hook.
    let deleted = delete(&world, &mut admin, user, "");
    assert_eq!(deleted.code(), DENIED);
    assert_eq!(deleted.body["detail"], "No deletion.", "{deleted:?}");
    assert_eq!(world.stored(user).deleted_at, None);
    world.delete(user);
    let plan = post(&world, &mut admin, user, "/purge-plan", &json!({}));
    let purged = post(&world, &mut admin, user, "/purge", &plan.body);
    assert_eq!(purged.code(), DENIED);
    assert_eq!(purged.body["detail"], "No purge.", "{purged:?}");
    assert!(world.stored(user).deleted_at.is_some());
}

#[test]
fn adm_4_org_4_the_last_owner_of_an_organization_cannot_be_deleted() {
    let (world, mut admin, user) = admin();
    let organization = world.organization(user);
    assert_eq!(delete(&world, &mut admin, user, "").code(), CONFLICT);
    assert_eq!(world.stored(user).deleted_at, None);
    run(world.auth.organizations().delete(organization)).unwrap();
    assert_eq!(delete(&world, &mut admin, user, "").code(), DONE);
}

#[test]
fn adm_4_org_4_an_administrator_restores_and_purges_a_deleted_organization() {
    let (world, mut admin, user) = admin();
    let none = json!({});
    let mut call = |rest: &str, body: &Value| admin.post(&world, &organization_path(rest), body);
    for rest in ["/restore", "/purge-plan"] {
        assert_eq!(call(rest, &none).code(), NOT_FOUND, "{rest}");
    }
    let organization = world.organization(user);
    // An active organization has nothing to restore, and the server does not purge it.
    assert_eq!(call("/restore", &none).code(), NOT_FOUND);
    assert_eq!(call("/purge-plan", &none).code(), CONFLICT);
    let delete = || run(world.auth.organizations().delete(organization)).unwrap();
    delete();
    let before = world.events.events().len();
    assert_eq!(call("/restore", &none).code(), DONE);
    delete();
    let plan = call("/purge-plan", &none);
    assert_eq!(plan.status, 200, "{plan:?}");
    let mut changed = plan.body.clone();
    changed["rows"][0]["rows"] = json!(99);
    let mut future = plan.body.clone();
    future["made_at"] = json!(world.at(1));
    for body in [&changed, &future] {
        assert_eq!(call("/purge", body).code(), CONFLICT);
    }
    world.advance(301);
    assert_eq!(call("/purge", &plan.body).code(), CONFLICT);
    let plan = call("/purge-plan", &none);
    assert_eq!(call("/purge", &plan.body).code(), DONE);
    assert_eq!(call("/purge", &plan.body).code(), NOT_FOUND);
    let events = world.events.events().split_off(before);
    for (name, found) in [
        (
            "restored",
            events
                .iter()
                .find(|event| matches!(event.kind, EventKind::OrganizationRestored)),
        ),
        (
            "purged",
            events
                .iter()
                .find(|event| matches!(event.kind, EventKind::OrganizationPurged)),
        ),
    ] {
        let event = found.expect(name);
        assert_eq!(event.actor, Actor::Administrator(fixtures::user_id(1)));
        assert_eq!(event.subject, Some(organization.into()));
    }
}

#[test]
fn adm_4_auth_admin_lists_and_revokes_the_sessions_with_the_actor_system() {
    let (world, _, user) = admin();
    let mut browser = world.session(user, Proof::One);
    let before = world.events.events().len();
    let list = run(world.auth.admin().list_sessions(user)).unwrap();
    assert_eq!(list.items.len(), 1);
    assert_eq!(Some(list.items[0].id), browser.session);
    assert!(!list.items[0].current);
    run(world.auth.admin().revoke_sessions(user)).unwrap();
    assert!(!is_signed_in(&world, &mut browser));
    let events = world.events.events().split_off(before);
    // PLT-2: one event for the session and one event for the action.
    assert_eq!(events.len(), 2);
    assert!(events.iter().all(|event| event.actor == Actor::System));
    let unknown = run(world.auth.admin().revoke_sessions(fixtures::user_id(99)));
    assert_eq!(unknown, Err(ErrorCode::NotFound));
}

#[test]
fn adm_4_without_the_organizations_feature_the_routes_give_unavailable() {
    let ports = TestPorts::new();
    let mut config = AdminConfig::default();
    config.require_second_factor = false;
    let auth = pqauth_testkit::builder(&ports)
        .unwrap()
        .feature(AdminFeature::new(config, ports.store.clone()))
        .build()
        .unwrap();
    let feature = auth
        .features()
        .find(|f| f.id() == FeatureId::Admin)
        .unwrap();
    let cx = Cx::system(&auth);
    let at = Timestamp::from_unix_micros(1).unwrap();
    let plan = json!({"id": organization_id(), "made_at": at, "rows": []});
    let simple = json!({"id": organization_id()});
    for (op, body) in [
        (RestoreOrganization::ID, &simple),
        (PlanOrganizationPurge::ID, &simple),
        (PurgeOrganization::ID, &plan),
    ] {
        let body = body.to_string();
        let input = RawInput {
            body: body.as_bytes(),
        };
        let answer = run(feature.call(&cx, op, input));
        assert_eq!(answer.err(), Some(ErrorCode::Unavailable), "{op:?}");
    }
}

#[test]
fn adm_4_arc_7_only_the_routes_that_send_a_message_have_the_class_send() {
    let (world, _, _) = admin();
    let admin = world.auth.routes().filter(|route| {
        route.path.starts_with("/v1/admin/") && matches!(route.rate_class, RateClass::Send)
    });
    let found: Vec<_> = admin.map(|route| route.path).collect();
    assert_eq!(
        found,
        ["/v1/admin/users", "/v1/admin/users/{id}/password-reset"]
    );
}

#[test]
fn adm_4_plt_2_the_revocation_emits_one_event_for_the_user_also_with_no_session() {
    for sessions in [0, 2] {
        let (world, mut admin, user) = admin();
        for _ in 0..sessions {
            world.session(user, Proof::One);
        }
        let before = world.events.events().len();
        let answer = delete(&world, &mut admin, user, "/sessions");
        assert_eq!(answer.code(), DONE);
        let events = events_of(&world, before, admin.user);
        let revoked = |event: &&AuditEvent| matches!(event.kind, EventKind::SessionRevoked(_));
        assert_eq!(events.iter().filter(revoked).count(), sessions);
        let all: Vec<_> = events
            .iter()
            .filter(|event| event.kind == EventKind::UserSessionsRevoked)
            .collect();
        assert_eq!(all.len(), 1, "{events:?}");
        assert_eq!(all[0].subject, Some(user.into()));
        assert_eq!(all[0].actor, Actor::Administrator(admin.user));
        assert_eq!(events.len(), sessions + 1, "{events:?}");
    }
}
