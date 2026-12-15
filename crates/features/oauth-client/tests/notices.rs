//! The notice of a linked provider (OAC-5, ADP-20).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use http::Method;
use pqauth_core::mail::{
    DeliveryError, LinkedProviderChange, LinkedProviderChanged, Mailer, OutboundEmail,
};
use pqauth_core::ports::BoxFuture;
use pqauth_oauth_client::store::OAuthClientStore as _;
use pqauth_types::{Email, IdentityId, UserId};
use serde_json::json;
use world::{Browser, CLIENT, WELCOME, World, location, oops, provider, run};

/// Runs the spawned tasks, and gives the notices of the outbox.
fn notices(world: &World) -> Vec<LinkedProviderChanged> {
    while world.ports.spawner.run_until_idle() > 0 {}
    let messages = world.ports.outbox.messages();
    messages
        .into_iter()
        .map(|message| match message {
            OutboundEmail::LinkedProviderChanged(notice) => notice,
            other => panic!("a different message: {}", other.type_name()),
        })
        .collect()
}

/// Links GitHub to the user of `browser`, and gives the target of the redirect.
fn link(world: &World, browser: &mut Browser) -> String {
    let sent = browser.start_link(world, "github");
    location(&browser.come_back(world, "github", sent.get("state")))
}

fn unlink(world: &World, browser: &mut Browser, id: IdentityId) -> u16 {
    let path = format!("/v1/user/identities/{id}");
    let response = browser.call(world, Method::DELETE, &path, "");
    response.status().as_u16()
}

#[test]
fn oac_5_adp_20_an_explicit_link_and_an_unlink_send_a_notice() {
    let world = World::new();
    world.github_with(5, "other@example.com", true);
    let user = world.user(1, true);
    let mut browser = world.session_browser(user, 1);
    assert_eq!(link(&world, &mut browser), WELCOME);
    let sent = notices(&world);
    assert_eq!(sent.len(), 1);
    // The notice goes to the address of the account, not to the address at the provider.
    assert_eq!(sent[0].to, Email::new("user1@example.com"));
    assert_eq!(sent[0].display_name.as_deref(), Some("User 1"));
    assert_eq!(sent[0].change, LinkedProviderChange::Linked);
    assert_eq!(sent[0].provider_name, "GitHub");
    assert_eq!(sent[0].occurred_at, world.now());
    assert_eq!(
        sent[0].request.client_address,
        Some(CLIENT.parse().unwrap())
    );
    // A second link of the same person changes no link.
    assert_eq!(link(&world, &mut browser), WELCOME);
    assert_eq!(notices(&world).len(), 1);
    // A refused unlink sends no notice.
    let github = world.identities(user)[0].id;
    assert_eq!(unlink(&world, &mut browser, github), 409);
    assert_eq!(notices(&world).len(), 1);
    world.github_with(6, "more@example.com", true);
    assert_eq!(link(&world, &mut browser), WELCOME);
    assert_eq!(unlink(&world, &mut browser, github), 204);
    let sent = notices(&world);
    assert_eq!(sent.len(), 3);
    assert_eq!(sent[2].to, Email::new("user1@example.com"));
    assert_eq!(sent[2].change, LinkedProviderChange::Unlinked);
    assert_eq!(sent[2].provider_name, "GitHub");
    assert_ne!(sent[1].message_id, sent[2].message_id);
}

#[test]
fn oac_5_adp_20_an_implicit_link_sends_a_notice_and_the_next_sign_in_sends_none() {
    let world = World::configured(|config| provider(config, "github").trusted = true);
    world.user(1, true);
    world.github_with(5, "USER1@example.com", true);
    assert_eq!(Browser::default().sign_in(&world, "github"), WELCOME);
    let sent = notices(&world);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].to, Email::new("user1@example.com"));
    assert_eq!(sent[0].change, LinkedProviderChange::Linked);
    assert_eq!(Browser::default().sign_in(&world, "github"), WELCOME);
    assert_eq!(notices(&world).len(), 1);
}

#[test]
fn oac_5_a_sign_up_and_a_refused_link_send_no_notice() {
    let world = World::new();
    world.github_with(5, "octo@example.com", true);
    for _ in 0..2 {
        assert_eq!(Browser::default().sign_in(&world, "github"), WELCOME);
    }
    let user = world.user(1, true);
    let mut browser = world.session_browser(user, 1);
    assert_eq!(link(&world, &mut browser), oops("already_exists"));
    assert_eq!(notices(&world), []);
}

#[test]
fn oac_5_a_user_with_no_verified_address_gets_no_notice() {
    let world = World::new();
    world.github_with(5, "octo@example.com", true);
    let user = world.user(1, false);
    let mut browser = world.session_browser(user, 1);
    assert_eq!(link(&world, &mut browser), WELCOME);
    assert_eq!(world.identities(user).len(), 1);
    assert_eq!(notices(&world), []);
}

#[test]
fn oac_5_the_notice_of_a_removed_provider_has_the_identifier_of_the_provider() {
    let world = World::new();
    world.github_with(5, "octo@example.com", true);
    let user = world.user(1, true);
    let mut browser = world.session_browser(user, 1);
    link(&world, &mut browser);
    // The application removed this provider from the configuration.
    let mut old = world.identities(user)[0].clone();
    old.id = IdentityId::new(world.now(), [7; 10]).unwrap();
    old.provider = "old-provider".into();
    let email = Email::new("user1@example.com");
    let guard = pqauth_oauth_client::store::LinkGuard::VerifiedEmail(&email);
    assert!(run(world.ports.store.link_identity(&old, &[], guard)).unwrap());
    assert_eq!(unlink(&world, &mut browser, old.id), 204);
    assert_eq!(notices(&world)[1].provider_name, "old-provider");
}

/// A mailer that sends no message. It counts the messages.
#[derive(Clone, Default)]
struct BrokenMailer(Arc<AtomicUsize>);

impl Mailer for BrokenMailer {
    fn send<'a>(&'a self, _: &'a OutboundEmail) -> BoxFuture<'a, Result<(), DeliveryError>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err(DeliveryError::Permanent) })
    }
}

#[test]
fn oac_5_a_failed_notice_does_not_undo_the_change() {
    let mailer = BrokenMailer::default();
    let world = World::with(
        |config| provider(config, "github").trusted = true,
        |builder, _| builder.mailer(mailer.clone()),
    );
    let sent = || {
        while world.ports.spawner.run_until_idle() > 0 {}
        mailer.0.load(Ordering::SeqCst)
    };
    let count = |user: UserId| world.identities(user).len();
    let (implicit, explicit) = (world.user(1, true), world.user(2, true));
    world.github_with(5, "user1@example.com", true);
    assert_eq!(Browser::default().sign_in(&world, "github"), WELCOME);
    assert_eq!((sent(), count(implicit)), (1, 1));
    let mut browser = world.session_browser(explicit, 2);
    for (subject, total) in [(6, 2), (7, 3)] {
        world.github_with(subject, "user2@example.com", true);
        assert_eq!(link(&world, &mut browser), WELCOME);
        assert_eq!(sent(), total);
    }
    let first = world.identities(explicit)[0].id;
    assert_eq!(unlink(&world, &mut browser, first), 204);
    assert_eq!((sent(), count(explicit)), (4, 1));
    let response = browser.call(&world, Method::GET, "/v1/user/identities", "");
    assert_ne!(world::json(&response), json!(null));
}
