//! The contract `AdministratorAccess`, which the admin feature implements (OAP-11, ADM-1). The
//! rules are the rules of the admin routes.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use pqauth_core::contracts::administrator_access;
use pqauth_core::events::{Actor, Event, EventKind, Outcome, record};
use pqauth_core::session::SESSION_COOKIE;
use pqauth_core::{Caller, Cx, ErrorCode};
use pqauth_testkit::now_or_never;
use pqauth_types::Secret;
use world::{Browser, Proof, World};

const GET: &str = "oauth_client:get";
const CREATE: &str = "oauth_client:create";

fn cx<'a>(world: &'a World, browser: &Browser) -> Cx<'a> {
    let caller = Caller {
        credential: Some(Secret::new(browser.cookie(SESSION_COOKIE))),
        ..Caller::default()
    };
    now_or_never(Cx::resolve(&world.auth, caller))
        .unwrap()
        .unwrap()
}

/// Examines the access of `browser`. Gives the code of the refusal.
fn examine(
    world: &World,
    browser: &Browser,
    permission: &'static str,
    changes: bool,
) -> Result<(), ErrorCode> {
    let cx = cx(world, browser);
    now_or_never(administrator_access(&cx, permission, changes))
        .unwrap()
        .map(|action| assert!(!action.is_system()))
        .map_err(|error| error.code())
}

#[test]
fn oap_11_adm_1_the_contract_permits_an_administrator_and_gives_the_actor() {
    let world = World::new();
    let browser = world.administrator(1, &["admin"]);
    let cx = cx(&world, &browser);
    let access = now_or_never(administrator_access(&cx, CREATE, true)).unwrap();
    let event = Event::new(EventKind::UserUnbanned, Outcome::Success);
    now_or_never(record(&access.unwrap(), event)).unwrap();
    let last = world.events.events().pop().unwrap();
    assert_eq!(last.actor, Actor::Administrator(browser.user));
}

#[test]
fn oap_11_adm_1_the_contract_refuses_a_request_that_an_admin_route_refuses() {
    let world = World::new();
    let none = Cx::new(&world.auth, Caller::default());
    let refused = now_or_never(administrator_access(&none, GET, false)).unwrap();
    assert_eq!(refused.err().unwrap().code(), ErrorCode::Unauthenticated);

    let denied = Err(ErrorCode::PermissionDenied);
    let user = world.user(2);
    let no_role = world.session(user, Proof::Totp);
    assert_eq!(examine(&world, &no_role, GET, false), denied);
    let other_role = world.administrator(3, &["support"]);
    assert_eq!(examine(&world, &other_role, GET, false), denied);

    let admin = world.administrator(1, &["admin"]);
    let classical = world.session(admin.user, Proof::ClassicalTotp);
    assert_eq!(examine(&world, &classical, GET, false), denied);
    let again = Err(ErrorCode::ReauthenticationRequired);
    let one_factor = world.session(admin.user, Proof::One);
    assert_eq!(examine(&world, &one_factor, GET, false), again);
    world.advance(3_600);
    assert_eq!(examine(&world, &admin, CREATE, true), again);
    assert_eq!(examine(&world, &admin, GET, false), Ok(()));
}
