//! `GET /v1/user/identities` and `DELETE /v1/user/identities/{id}` (OAC-5, OAC-6).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;

use http::Method;
use pqauth_core::events::{Actor, EventKind, Outcome};
use pqauth_credentials::store::{CredentialStore as _, StoredPassword};
use pqauth_credentials::{Credentials, CredentialsConfig};
use pqauth_oauth_client::store::{Identity, LinkGuard, OAuthClientStore as _};
use pqauth_passwordless::{Passwordless, PasswordlessConfig};
use pqauth_testkit::TestPorts;
use pqauth_types::{IdentityId, UserId};
use serde_json::{Value, json};
use world::{Browser, World, json, problem, run};

const LIST: &str = "/v1/user/identities";

/// Links the identity `n` at `provider` to `user`, directly in the store.
fn link(world: &World, user: UserId, n: u8, provider: &str) -> IdentityId {
    let id = IdentityId::new(world.now(), [n; 10]).unwrap();
    let session = world::session_id(world.now(), n);
    world.session_browser(user, n);
    let row = Identity {
        id,
        user_id: user,
        provider: provider.into(),
        subject: format!("subject-{n}"),
        email: None,
        email_verified: false,
        tokens: None,
        created_at: world.now(),
        updated_at: world.now(),
    };
    let guard = LinkGuard::Session(session);
    assert!(run(world.ports.store.link_identity(&row, &["a".into()], guard)).unwrap());
    id
}

fn unlink(world: &World, browser: &mut Browser, id: IdentityId) -> (u16, String) {
    problem(&browser.call(world, Method::DELETE, &format!("{LIST}/{id}"), ""))
}

const LAST: &str = "last_sign_in_method";

#[test]
fn oac_5_the_list_has_the_identities_of_the_user_and_no_token() {
    let world = World::new();
    world.github_with(5, "octo@example.com", true);
    let mut browser = Browser::default();
    browser.sign_in(&world, "github");
    let user = world.signed_in(&browser).unwrap();
    let first = world.identities(user)[0].clone();
    world.ports.clock.advance(Duration::from_secs(1));
    let second = link(&world, user, 2, "discord");
    link(&world, world.user(8, true), 3, "discord");
    let response = browser.call(&world, Method::GET, LIST, "");
    assert_eq!(response.status().as_u16(), 200);
    let expected = json!({ "identities": [
        { "id": first.id, "provider": "github", "email": "octo@example.com", "linked_at": first.created_at },
        { "id": second, "provider": "discord", "linked_at": world.now() },
    ] });
    assert_eq!(json(&response), expected);
    let response = Browser::default().call(&world, Method::GET, LIST, "");
    assert_eq!(problem(&response), (401, "unauthenticated".into()));
}

#[test]
fn oac_5_oac_6_an_unlink_deletes_the_identity_and_its_tokens() {
    let world = World::new();
    world.github_with(5, "octo@example.com", true);
    let mut browser = Browser::default();
    browser.sign_in(&world, "github");
    let user = world.signed_in(&browser).unwrap();
    let github = world.identities(user)[0].id;
    let discord = link(&world, user, 2, "discord");
    let sealed = || run(world.ports.store.count_sealed_with_key_version(1)).unwrap();
    // The identity, and the verifier of the completed flow.
    assert_eq!(sealed(), 2);
    let response = browser.call(&world, Method::DELETE, &format!("{LIST}/{github}"), "");
    assert_eq!(response.status().as_u16(), 204);
    assert_eq!(sealed(), 1);
    assert_eq!(world.identity("github", "5"), None);
    let rows = world.identities(user);
    assert_eq!(rows.iter().map(|row| row.id).collect::<Vec<_>>(), [discord]);
    let events = world.event_list();
    let event = events
        .iter()
        .find(|event| event.kind == EventKind::IdentityUnlinked)
        .unwrap();
    assert_eq!(event.subject, Some(user.into()));
    assert_eq!(event.actor, Actor::User(user));
    assert_eq!(event.outcome, Outcome::Success);
}

#[test]
fn oac_5_the_last_sign_in_method_stays() {
    let world = World::new();
    // The user has a verified address, but this server has no feature that uses it.
    let user = world.user(1, true);
    let id = link(&world, user, 1, "github");
    let mut browser = world.session_browser(user, 9);
    assert_eq!(unlink(&world, &mut browser, id), (409, LAST.into()));
    // A provider that is not in the configuration gives no sign-in.
    let old = link(&world, user, 2, "old-provider");
    assert_eq!(unlink(&world, &mut browser, id), (409, LAST.into()));
    assert_eq!(unlink(&world, &mut browser, old).0, 204);
    let second = link(&world, user, 3, "github");
    assert_eq!(unlink(&world, &mut browser, id).0, 204);
    assert_eq!(unlink(&world, &mut browser, second), (409, LAST.into()));
    assert_eq!(world.identities(user).len(), 1);
}

#[test]
fn oac_5_two_unlink_requests_at_the_same_time_keep_one_identity() {
    let world = World::new();
    let user = world.user(1, true);
    let first = link(&world, user, 1, "github");
    let second = link(&world, user, 2, "discord");
    let mut browser = world.session_browser(user, 9);
    // The other request deletes `second` after this request read the two rows.
    world.double.before("delete_identity", move |store| {
        assert!(run(store.delete_identity(user, second, Some(first))).unwrap());
    });
    assert_eq!(unlink(&world, &mut browser, first), (409, LAST.into()));
    assert_eq!(world.identities(user).len(), 1);
}

#[test]
fn oac_5_an_unlink_uses_a_different_identity_after_a_concurrent_change() {
    let world = World::new();
    let user = world.user(1, true);
    let first = link(&world, user, 1, "github");
    let second = link(&world, user, 2, "discord");
    let third = link(&world, user, 3, "issuer");
    let mut browser = world.session_browser(user, 9);
    world.double.before("delete_identity", move |store| {
        assert!(run(store.delete_identity(user, second, None)).unwrap());
    });
    assert_eq!(unlink(&world, &mut browser, first).0, 204);
    assert_eq!(world.identities(user)[0].id, third);
    // The same identity is already unlinked by a different request.
    let fourth = link(&world, user, 4, "github");
    world.double.before("delete_identity", move |store| {
        assert!(run(store.delete_identity(user, fourth, None)).unwrap());
    });
    let found = unlink(&world, &mut browser, fourth);
    assert_eq!(found, (404, "not_found".into()));
}

#[test]
fn oac_5_a_usable_password_or_an_email_link_is_a_different_sign_in_method() {
    for verified in [true, false] {
        // The table of the passwords.
        let world = World::with(
            |_| {},
            |builder, ports| {
                let feature = Credentials::new(CredentialsConfig::default(), ports.store.clone());
                builder.feature(feature)
            },
        );
        let user = world.user(1, verified);
        let id = link(&world, user, 1, "github");
        let mut browser = world.session_browser(user, 9);
        assert_eq!(unlink(&world, &mut browser, id), (409, LAST.into()));
        let row = StoredPassword {
            hash: pqauth_crypto::password::PasswordHash::from_phc(
                "$argon2id$v=19$m=8,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo",
            ),
            pepper_version: None,
            reset_required_at: None,
            updated_at: world.now(),
        };
        run(world.ports.store.create_password(user, &row)).unwrap();
        let expected = if verified { 204 } else { 409 };
        assert_eq!(unlink(&world, &mut browser, id).0, expected);

        let world = World::with(
            |_| {},
            |builder, ports: &TestPorts| {
                let config = PasswordlessConfig::default();
                builder.feature(Passwordless::new(config, ports.store.clone()))
            },
        );
        let user = world.user(1, verified);
        let id = link(&world, user, 1, "github");
        let mut browser = world.session_browser(user, 9);
        assert_eq!(unlink(&world, &mut browser, id).0, expected);
    }
}

#[test]
fn oac_5_an_unlink_finds_only_the_identities_of_the_user() {
    let world = World::new();
    let (user, other) = (world.user(1, true), world.user(2, true));
    link(&world, user, 1, "github");
    let foreign = link(&world, other, 2, "github");
    let mut browser = world.session_browser(user, 9);
    let unknown = IdentityId::new(world.now(), [0x77; 10]).unwrap();
    for id in [foreign, unknown] {
        let found = unlink(&world, &mut browser, id);
        assert_eq!(found, (404, "not_found".into()));
    }
    let response = browser.call(&world, Method::DELETE, &format!("{LIST}/abc"), "");
    assert_eq!(problem(&response), (400, "malformed_request".into()));
    assert_eq!(world.identities(other).len(), 1);
}

#[test]
fn ses_5_an_unlink_must_have_a_fresh_session() {
    let world = World::new();
    let user = world.user(1, true);
    let id = link(&world, user, 1, "github");
    link(&world, user, 2, "discord");
    let mut browser = world.session_browser(user, 9);
    world.ports.clock.advance(Duration::from_hours(1));
    let found = unlink(&world, &mut browser, id);
    assert_eq!(found, (403, "reauthentication_required".into()));
    let response = browser.call(&world, Method::GET, LIST, "");
    assert_eq!(
        json(&response)["identities"].as_array().map(Vec::len),
        Some(2)
    );
    let found = unlink(&world, &mut Browser::default(), id);
    assert_eq!(found, (401, "unauthenticated".into()));
    assert_ne!(json(&response), Value::Null);
}

#[test]
fn ses_5_a_provider_is_a_step_up_method_only_with_an_identity_at_a_provider_of_the_configuration() {
    use pqauth_core::contracts::{StepUpMethod, has_first_factor_outside};
    use pqauth_core::feature::FeatureId;
    use pqauth_core::route::Requirement;
    use pqauth_core::step_up::step_up_methods;
    use pqauth_core::{Caller, Cx};

    let world = World::new();
    let cx = Cx::new(&world.auth, Caller::default());
    let list = |user| run(step_up_methods(&cx, user, Requirement::FreshSession)).unwrap();
    let first_factor =
        |user| run(has_first_factor_outside(&cx, user, FeatureId::Credentials)).unwrap();
    let (linked, removed, none) = (
        world.user(1, true),
        world.user(2, true),
        world.user(3, true),
    );
    link(&world, linked, 1, "github");
    link(&world, removed, 2, "removed-provider");
    assert_eq!(list(linked), [StepUpMethod::Provider]);
    assert!(first_factor(linked));
    for user in [removed, none] {
        assert_eq!(list(user), []);
        assert!(!first_factor(user));
    }
}

#[test]
fn oac_5_the_sign_in_methods_have_each_linked_provider_of_the_configuration_one_time() {
    let world = World::new();
    let user = world.user(1, true);
    link(&world, user, 2, "discord");
    link(&world, user, 3, "github");
    link(&world, user, 4, "github");
    link(&world, user, 5, "removed");
    let mut browser = world.session_browser(user, 6);
    let response = browser.call(&world, Method::GET, "/v1/user/sign-in-methods", "");
    assert_eq!(response.status(), 200);
    // The answer has no subject and no address of the provider.
    assert_eq!(
        json(&response),
        json!({
            "password": false,
            "providers": [
                { "id": "github", "name": "GitHub" },
                { "id": "discord", "name": "Discord" },
            ],
            "factors": [],
            "passkeys": 0,
        })
    );
}
