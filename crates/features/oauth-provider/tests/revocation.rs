//! The revocation of the grants and the maintenance of the tokens (OAP-7, OAP-12, STO-9).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use pqauth_admin::AuthAdmin as _;
use pqauth_core::Cx;
use pqauth_core::contracts::KernelEvent;
use pqauth_core::deletion::delete_user;
use pqauth_core::session::SessionStore as _;
use pqauth_oauth_provider::AuthOAuthProvider as _;
use pqauth_testkit::{fixtures, now_or_never};
use pqauth_types::UserId;
use serde_json::json;
use world::flow::Client;
use world::tokens::*;
use world::{World, with};

fn user() -> UserId {
    fixtures::user_id(2)
}

/// A world with an opaque client, the offline tokens of the user 2, and those of the user 3.
fn start() -> (World, Client, Tokens, Tokens) {
    let world = World::new();
    let client = world.client_with(|body| with(body, "token_format", json!("opaque")));
    let tokens = world.tokens(&client, OFFLINE);
    let code = world.new_code(&client, world.user(3, &[]), OFFLINE);
    let other = world.token(&client, &code_form(&code)).ok();
    (world, client, tokens, other)
}

/// Makes sure that only the tokens of the user 2 stopped.
fn assert_revoked(world: &World, client: &Client, tokens: &Tokens, other: &Tokens, name: &str) {
    let answer = world.refresh(client, tokens.refresh());
    assert_eq!(answer.error(), INVALID_GRANT, "{name}");
    assert_eq!(world.live(tokens.access()), None, "{name}");
    assert!(world.live(other.access()).is_some(), "{name}");
    world.refresh(client, other.refresh()).ok();
}

#[test]
fn oap_12_a_password_change_and_a_deny_of_a_sign_in_revoke_the_grants_of_the_user() {
    // The change and the reset of a password emit the same event.
    for event in [
        KernelEvent::PasswordChanged(user()),
        KernelEvent::SignInDenied(user()),
        KernelEvent::UserBanned(user()),
        KernelEvent::UserDeleted(user()),
    ] {
        let (world, client, tokens, other) = start();
        world.emit(&event);
        assert!(world.is_revoked(tokens.refresh()));
        assert_revoked(&world, &client, &tokens, &other, &format!("{event:?}"));
    }
}

#[test]
fn oap_12_the_other_kernel_events_revoke_no_grant() {
    let (world, client, tokens, _) = start();
    let store = &world.ports.store;
    let sessions = now_or_never(store.list_sessions(user(), world.at(0)));
    let (session, _) = sessions.unwrap().unwrap().pop().unwrap();
    for event in [
        KernelEvent::UserCreated(user()),
        KernelEvent::EmailVerified(user()),
        KernelEvent::SessionRevoked(session.id),
        KernelEvent::UserRestored(user()),
    ] {
        world.emit(&event);
    }
    world.refresh(&client, tokens.refresh()).ok();
}

#[test]
fn adm_2_the_end_of_a_ban_does_not_bring_a_grant_back() {
    let (world, client, tokens, other) = start();
    let admin = world.auth.admin();
    now_or_never(admin.ban(user(), "x", None)).unwrap().unwrap();
    assert_revoked(&world, &client, &tokens, &other, "ban");
    now_or_never(admin.unban(user())).unwrap().unwrap();
    let answer = world.refresh(&client, tokens.refresh());
    assert_eq!(answer.error(), INVALID_GRANT);
    assert_eq!(world.live(tokens.access()), None);
}

#[test]
fn oap_12_a_deletion_of_the_user_revokes_the_grants_also_after_a_restore() {
    let (world, client, tokens, other) = start();
    let cx = Cx::system(&world.auth);
    now_or_never(delete_user(&cx, user())).unwrap().unwrap();
    assert_revoked(&world, &client, &tokens, &other, "deletion");
    let restored = now_or_never(pqauth_core::deletion::restore_user(&cx, user()));
    restored.unwrap().unwrap();
    let answer = world.refresh(&client, tokens.refresh());
    assert_eq!(answer.error(), INVALID_GRANT);
}

#[test]
fn oap_7_the_removal_of_a_consent_revokes_the_grants_for_the_resource() {
    let world = World::new();
    let client = world.client_with(|body| with(body, "token_format", json!("opaque")));
    let user = world.user(2, &[]);
    let visitor = world.visitor(user);
    let code = visitor.code(&world, &request(&client, OFFLINE));
    let tokens = world.token(&client, &code_form(&code)).ok();
    let issuer = request(&client, "openid").without("resource");
    let code = visitor.code(&world, &issuer);
    let of_issuer = world.token(&client, &code_form(&code)).ok();
    let consent = world
        .consent(user, &client, Some(&client.resource))
        .unwrap();
    let path = format!("/v1/oauth/consents/{}", consent.id);
    let removed = visitor.call(&world, &http::Method::DELETE, &path, &json!({}));
    assert_eq!(removed.status, 204);
    assert_revoked(&world, &client, &tokens, &of_issuer, "consent");
}

#[test]
fn oap_12_the_application_can_revoke_all_grants_of_a_user() {
    let (world, client, tokens, other) = start();
    let provider = world.auth.oauth_provider();
    let revoke = |id| {
        now_or_never(provider.revoke_user_grants(id))
            .unwrap()
            .unwrap()
    };
    assert_eq!(revoke(user()), 1);
    assert_revoked(&world, &client, &tokens, &other, "application");
    assert_eq!(revoke(user()), 0);
    assert_eq!(revoke(fixtures::user_id(9)), 0);
}

#[test]
fn sto_14_the_deletion_of_a_client_or_a_resource_removes_the_grants() {
    for of_client in [true, false] {
        let (world, client, tokens, other) = start();
        let path = if of_client {
            &client.path
        } else {
            &client.resource_path
        };
        assert_eq!(client.admin.delete(&world, path).status, 204);
        for tokens in [&tokens, &other] {
            assert_eq!(world.stored(tokens.refresh()), None);
            assert_eq!(world.live(tokens.access()), None);
        }
    }
}

#[test]
fn sto_9_the_maintenance_removes_the_expired_tokens_and_the_ended_grants() {
    let (world, client, tokens, other) = start();
    let maintain = || now_or_never(world.auth.maintenance()).unwrap().unwrap();
    let grants = || {
        use pqauth_core::user::UserStore as _;
        let cx = Cx::system(&world.auth);
        now_or_never(delete_user(&cx, user())).unwrap().unwrap();
        let plan = now_or_never(world.ports.store.count_purge(user())).unwrap();
        let rows = plan.unwrap().unwrap();
        let rows = rows.into_iter().filter(|row| row.rows > 0);
        let tables = rows.map(|row| row.table.to_owned());
        tables
            .filter(|table| table.contains("oauth"))
            .collect::<Vec<_>>()
    };
    maintain();
    let second = world.refresh(&client, tokens.refresh()).ok();
    now_or_never(
        world
            .auth
            .oauth_provider()
            .revoke_user_grants(fixtures::user_id(3)),
    )
    .unwrap()
    .unwrap();
    // A row stays one hour, because a request can use it at the same time.
    maintain();
    assert!(world.stored(other.refresh()).is_some());
    world.advance(3600);
    maintain();
    assert_eq!(world.stored(other.refresh()), None);
    assert!(world.stored(second.refresh()).is_some());
    // The 30 days of the last token and one hour.
    world.advance(30 * 86_400);
    maintain();
    assert_eq!(world.stored(second.refresh()), None);
    assert_eq!(world.stored(tokens.refresh()), None);
    assert_eq!(
        grants(),
        ["pqauth_oauth_consents", "pqauth_oauth_consent_scopes"]
    );
}

#[test]
fn oap_12_crd_6_a_change_of_the_address_by_an_administrator_revokes_the_grants() {
    let (world, client, tokens, other) = start();
    let path = format!("/v1/admin/users/{}", user());
    // A change of the name and an equal address revoke no grant.
    for body in [
        json!({"name": "New"}),
        json!({"email": "user2@example.com"}),
    ] {
        assert_eq!(client.admin.patch(&world, &path, &body).status, 204);
        assert!(!world.is_revoked(tokens.refresh()), "{body}");
        assert!(world.live(tokens.access()).is_some(), "{body}");
    }
    let body = json!({"email": "new@example.com"});
    assert_eq!(client.admin.patch(&world, &path, &body).status, 204);
    assert_revoked(&world, &client, &tokens, &other, "address");
}

#[test]
fn oap_12_adm_4_the_end_of_all_sessions_by_an_administrator_revokes_the_grants() {
    for with_session in [true, false] {
        let (world, client, tokens, other) = start();
        if !with_session {
            let ended = now_or_never(world.ports.store.delete_sessions(user(), None));
            assert_eq!(ended.unwrap().unwrap().len(), 1);
            assert!(world.live(tokens.access()).is_some());
        }
        let path = format!("/v1/admin/users/{}/sessions", user());
        assert_eq!(client.admin.delete(&world, &path).status, 204);
        let name = format!("with a session: {with_session}");
        assert_revoked(&world, &client, &tokens, &other, &name);
    }
}

/// The user removes the consent to stop such a grant.
#[test]
fn oap_12_ses_6_a_grant_with_offline_access_continues_after_the_user_ends_the_sessions() {
    let (world, client, tokens, _) = start();
    let sessions = || world.ports.store.session_count(user());
    let browser = world.session(user(), false);
    let list = browser.get(&world, "/v1/sessions");
    let items = list.body["items"].as_array().unwrap();
    let first = items.iter().find(|item| item["current"] == json!(false));
    let path = format!("/v1/sessions/{}", first.unwrap()["id"].as_str().unwrap());
    assert_eq!(browser.delete(&world, &path).status, 204);
    assert_eq!(sessions(), 1);
    assert!(world.live(tokens.access()).is_some());
    let tokens = world.refresh(&client, tokens.refresh()).ok();
    let ended = browser.post(&world, "/v1/sessions/revoke", &json!({}));
    assert_eq!(ended.status, 204);
    assert_eq!(sessions(), 0);
    assert!(world.live(tokens.access()).is_some());
    world.refresh(&client, tokens.refresh()).ok();
}
