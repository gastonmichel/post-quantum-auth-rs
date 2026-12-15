//! The work of the maintenance call: the expiry notices and the deletion (AKY-1, STO-9).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use http::Method;
use pqauth_api_keys::store::ApiKeyStore as _;
use pqauth_core::mail::{DeliveryError, Mailer, OutboundEmail};
use pqauth_core::ports::BoxFuture;
use pqauth_testkit::{TestPorts, fixtures, now_or_never};
use serde_json::json;
use world::{DAY, Organizations, World};

fn one(address: &str, at: pqauth_types::Timestamp) -> (String, pqauth_types::Timestamp) {
    (address.to_owned(), at)
}

#[test]
fn aky_1_the_notice_goes_out_7_days_before_the_expiry_one_time() {
    let world = World::new();
    let client = world.client(1);
    let expires_at = world.later(20 * DAY);
    client.key_for(&world, 20 * DAY);
    world.advance(13 * DAY - 1);
    world.maintain();
    assert_eq!(world.notices(), []);
    world.advance(1);
    world.maintain();
    assert_eq!(world.notices(), [one("user1@example.com", expires_at)]);
    world.advance(DAY);
    world.maintain();
    assert_eq!(world.notices().len(), 1);
}

#[test]
fn aky_1_two_maintenance_calls_send_one_notice() {
    let ports = TestPorts::new();
    let users = world::Users::default();
    let first = World::instance(ports.clone(), 1, users.clone(), |_| {}, |builder| builder);
    let second = World::instance(ports, 2, users, |_| {}, |builder| builder);
    let client = first.client(1);
    let key = client.key_for(&first, 20 * DAY);
    first.advance(14 * DAY);
    // The second instance read the key before the first instance sent the notice.
    let store = &first.ports.store;
    let until = first.later(7 * DAY);
    let read = now_or_never(store.list_expiring_api_keys(first.now(), until, None, 10));
    let read = read.unwrap().unwrap();
    first.maintain();
    let claim = store.claim_expiry_notice(key.id(), read[0].expires_at, first.now());
    assert_eq!(now_or_never(claim).unwrap(), Ok(false));
    second.maintain();
    assert_eq!(first.notices().len(), 1);
}

#[test]
fn aky_1_a_key_with_a_life_of_7_days_or_less_gets_no_notice() {
    let world = World::new();
    let client = world.client(1);
    client.key_for(&world, 7 * DAY);
    client.key_for(&world, DAY);
    world.maintain();
    world.advance(DAY - 1);
    world.maintain();
    assert_eq!(world.notices(), []);
    client_with_longer_life(&world);
}

/// A key that lives one second longer gets the notice.
fn client_with_longer_life(world: &World) {
    let client = world.client(2);
    client.key_for(world, 7 * DAY + 1);
    world.advance(1);
    world.maintain();
    assert_eq!(world.notices().len(), 1);
}

#[test]
fn aky_1_a_new_expiry_time_makes_a_new_notice_possible() {
    let world = World::new();
    let client = world.client(1);
    let key = client.key_for(&world, 20 * DAY);
    world.advance(14 * DAY);
    world.maintain();
    assert_eq!(world.notices().len(), 1);

    // A change of the name, and the same expiry time, do not make a new notice possible.
    let client = world.session(client.user, 1);
    let same = json!({"name": "new", "expires_at": key.body["expires_at"]});
    assert_eq!(client.patch(&world, &key.id, &same).status, 200);
    world.maintain();
    assert_eq!(world.notices().len(), 1);

    let expires_at = world.later(30 * DAY);
    let change = json!({"expires_at": expires_at});
    assert_eq!(client.patch(&world, &key.id, &change).status, 200);
    world.maintain();
    assert_eq!(world.notices().len(), 1);
    world.advance(23 * DAY);
    world.maintain();
    assert_eq!(world.notices()[1], one("user1@example.com", expires_at));
}

#[test]
fn sto_19_a_key_of_a_deleted_owner_gets_no_notice() {
    let world = World::new();
    let client = world.client(1);
    client.key_for(&world, 20 * DAY);
    world.advance(14 * DAY);
    world.ports.store.soft_delete_user(client.user);
    world.maintain();
    assert_eq!(world.notices(), []);
}

#[test]
fn aky_3_the_policy_of_the_kind_gives_the_recipient_of_the_notice() {
    let manager = fixtures::user_id(1);
    let world = World::with(|_| {}, |builder| builder.feature(Organizations { manager }));
    let client = world.client(1);
    let path = format!("/v1/principals/{}/api-keys", world.organization(8));
    let body = json!({"name": "ci", "scopes": ["project:read"]});
    client.send(&world, Method::POST, &path, &body).key();
    world.advance(85 * DAY);
    world.maintain();
    let notices = world.notices();
    assert_eq!(notices, [one("user1@example.com", world.later(5 * DAY))]);
}

/// A mailer that fails for the user 1.
struct OneFailure(pqauth_testkit::MailOutbox);

impl Mailer for OneFailure {
    fn send<'a>(&'a self, message: &'a OutboundEmail) -> BoxFuture<'a, Result<(), DeliveryError>> {
        match message {
            OutboundEmail::ApiKeyExpiring(notice) if notice.to.as_str() == "user1@example.com" => {
                Box::pin(async { Err(DeliveryError::Permanent) })
            }
            _ => self.0.send(message),
        }
    }
}

#[test]
fn aky_1_a_message_that_fails_does_not_stop_the_other_notices_and_the_deletion() {
    let ports = TestPorts::new();
    let mailer = OneFailure(ports.outbox.clone());
    let users = world::Users::default();
    let world = World::instance(ports, 1, users, |_| {}, |builder| builder.mailer(mailer));
    let old = world.client(3);
    old.key_for(&world, 300);
    world.client(1).key_for(&world, 40 * DAY);
    world.client(2).key_for(&world, 40 * DAY);
    world.advance(35 * DAY);
    let result = now_or_never(world.auth.maintenance()).unwrap();
    assert_eq!(
        result.unwrap_err().code(),
        pqauth_core::ErrorCode::Unavailable
    );
    let addresses: Vec<_> = world.notices().into_iter().map(|(to, _)| to).collect();
    assert_eq!(addresses, ["user2@example.com"]);
    let list = now_or_never(world.ports.store.list_api_keys(old.user.into()));
    assert_eq!(list.unwrap(), Ok(Vec::new()));
}

#[test]
fn aky_1_the_maintenance_call_deletes_a_key_30_days_after_its_expiry() {
    let world = World::new();
    let client = world.client(1);
    let key = client.key_for(&world, DAY);
    let live = client.key(&world);
    let listed = || {
        let list = client.get(&world, "/v1/api-keys").body;
        let keys = list["api_keys"].as_array().unwrap().clone();
        keys.iter()
            .map(|key| key["id"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    world.advance(31 * DAY - 1);
    world.maintain();
    assert_eq!(listed().len(), 2);
    assert!(listed().contains(&key.id));
    world.advance(1);
    world.maintain();
    assert_eq!(listed(), [live.id]);
}

#[test]
fn sto_9_the_notices_and_the_deletion_work_in_batches() {
    let world = World::with(|config| config.max_keys = 5_000, |builder| builder);
    let client = world.client(1);
    let store = &world.ports.store;
    let mut key = pqauth_api_keys::store::StoredApiKey {
        id: client.key(&world).id(),
        owner_id: client.user.into(),
        created_by: None,
        name: String::from("ci"),
        display_prefix: String::from("AAAAAAAA"),
        scopes: vec![String::from("project:read")],
        rate_limit: None,
        expires_at: Some(world.later(20 * DAY)),
        last_used_at: None,
        created_at: world.now(),
    };
    for n in 0..1_001_u16 {
        let mut random = [7; 10];
        random[..2].copy_from_slice(&n.to_be_bytes());
        key.id = pqauth_types::ApiKeyId::new(world.now(), random).unwrap();
        let mut digest = [0; 32];
        digest[..2].copy_from_slice(&n.to_be_bytes());
        let digest = pqauth_core::store::TokenDigest::from_bytes(digest);
        let written = now_or_never(store.create_api_key(&key, &digest, 5_000));
        assert_eq!(written.unwrap(), Ok(true));
    }
    world.advance(14 * DAY);
    world.maintain();
    assert_eq!(world.notices().len(), 1_001);
    world.advance(36 * DAY);
    world.maintain();
    let left = now_or_never(store.list_api_keys(client.user.into()));
    assert_eq!(left.unwrap().unwrap().len(), 1);
}
