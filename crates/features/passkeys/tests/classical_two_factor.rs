//! The classical passkey with the real credentials and two-factor features (PKY-14): the user
//! turns on the choice, and then signs in with a password and the classical passkey.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::sync::Arc;

use http::Method;
use pqauth_core::device::{DEVICE_COOKIE, DeviceStore as _, KnownDevice};
use pqauth_core::session::{AuthMethod, SessionStore as _, Strength};
use pqauth_core::user::User;
use pqauth_crypto::token::{self, TokenKind};
use pqauth_testkit::{FakeEntropy, FakeForeignVerifier, now_or_never};
use pqauth_two_factor::{TwoFactor, TwoFactorConfig};
use pqauth_types::{DeviceId, Email, SessionId, Timestamp, UserId};
use serde_json::json;
use world::{Authenticator, World};

const GOOD: &str = "correct horse battery staple";

/// A world with the credentials feature, the two-factor feature and the fake verifier.
fn world() -> World {
    World::sign_up_with(
        |config| config.classical_verifier = Some(Arc::new(FakeForeignVerifier::new())),
        |_| {},
        |builder, store| builder.feature(TwoFactor::new(TwoFactorConfig::default(), store.clone())),
    )
}

/// Writes the user 1 with a verified address and the password [`GOOD`].
fn password_user(world: &World) -> UserId {
    let user = world.unverified_password_user(1, GOOD);
    world.ports.store.insert_user(User {
        id: user,
        email: Some(Email::new("user1@example.com")),
        email_verified_at: Some(world.now()),
        name: Some("User 1".to_owned()),
    });
    user
}

/// Gives the value of a cookie `Name=value` of a known device of `user` (SES-10).
fn known_device(world: &World, user: UserId) -> String {
    let parsed = token::generate(TokenKind::KnownDevice, &FakeEntropy::with_seed(77)).unwrap();
    let now = world.now();
    let device = KnownDevice {
        id: DeviceId::new(now, [7; 10]).unwrap(),
        user_id: user,
        token_digest: token::digest(&parsed),
        label: None,
        ip: None,
        created_at: now,
        last_used_at: now,
        expires_at: Timestamp::from_unix_micros(now.unix_micros() + 86_400_000_000).unwrap(),
        skip_second_factor_until: None,
    };
    now_or_never(world.ports.store.create_device(&device))
        .unwrap()
        .unwrap();
    format!("{DEVICE_COOKIE}={}", parsed.expose_secret())
}

#[test]
fn pky_14_a_user_with_only_a_classical_passkey_turns_on_the_choice_and_signs_in_with_a_password() {
    let world = world();
    let user = password_user(&world);
    let client = world.session(user, 1);
    let authenticator = Authenticator::es256(1);
    client.register(&world, &authenticator);
    // PKY-12: the user turns on the choice and gets the recovery codes.
    let enabled = client.send(&world, Method::POST, "/v1/two-factor/passkey", &json!({}));
    assert_eq!(enabled.status, 200, "{:?}", enabled.body);
    assert_eq!(enabled.body["recovery_codes"].as_array().unwrap().len(), 10);

    // The password gives a challenge with the passkey and the recovery codes.
    let device = known_device(&world, user);
    let body = json!({"email": "user1@example.com", "password": GOOD});
    let signed_in = world.anonymous("/v1/sign-in/password", &body, Some(&device));
    let answer = &signed_in.answer;
    assert_eq!(
        answer.body["status"], "challenge_required",
        "{:?}",
        answer.body
    );
    assert_eq!(
        answer.body["challenge"]["methods"],
        json!(["passkey", "recovery_code"])
    );
    let id = answer.body["challenge"]["id"].as_str().unwrap();
    let binding = signed_in.cookie("__Host-pqauth.challenge").unwrap();
    let cookies = format!("{device}; __Host-pqauth.challenge={binding}");

    // The classical passkey answers the challenge.
    let path = format!("/v1/challenges/{id}/passkey-options");
    let options = world.anonymous(&path, &json!({}), Some(&cookies));
    assert_eq!(options.answer.status, 200, "{:?}", options.answer.body);
    let credential = authenticator.get(&options.answer.body, None);
    let path = format!("/v1/challenges/{id}/verify");
    let body = json!({"method": "passkey", "credential": credential});
    let completed = world.anonymous(&path, &body, Some(&cookies));
    assert_eq!(completed.answer.status, 200, "{:?}", completed.answer.body);
    assert_eq!(completed.answer.body["status"], "complete");
    assert_eq!(completed.answer.body["session"]["assurance"], 2);

    // The session is classical, with the method passkey of the strength classical.
    let session: SessionId = completed.answer.body["session"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let found = now_or_never(world.ports.store.find_session_by_id(session, world.now()));
    assert!(found.unwrap().unwrap().unwrap().0.classical);
    let methods = world.ports.store.session_methods(session);
    let records: Vec<_> = methods.iter().map(|r| (r.method, r.strength)).collect();
    assert_eq!(
        records,
        [
            (AuthMethod::Password, Strength::Symmetric),
            (AuthMethod::Passkey, Strength::Classical)
        ]
    );
}
