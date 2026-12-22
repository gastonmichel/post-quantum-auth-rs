//! The registration of a passkey through the HTTP kernel with the memory store (PKY-9).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use pqauth_codec::base64url;
use pqauth_core::challenge::{ChallengePurpose, ChallengeStore as _};
use pqauth_passkeys::UserVerification;
use pqauth_passkeys::store::PasskeyStore as _;
use serde_json::{Value, json};
use world::authenticator::{UP, UP_UV_BE};
use world::{Authenticator, DAY, World};

const DENIED: (u16, &str) = (422, "validation_failed");
const INVALID_TOKEN: (u16, &str) = (401, "invalid_token");

/// The open registration challenges of the store.
fn open_challenges(world: &World) -> usize {
    let challenges = world.ports.store.challenges().into_iter();
    challenges
        .filter(|c| c.purpose == ChallengePurpose::PasskeyRegistration)
        .filter(|c| c.consumed_at.is_none() && c.expires_at > world.now())
        .count()
}

#[test]
fn pky_9_the_options_have_the_values_of_the_record() {
    let world = World::new();
    let ada = world.client(1);
    let options = ada.options(&world);
    assert_eq!(options.status, 200, "{:?}", options.body);
    let body = &options.body;
    assert_eq!(body["rp"], json!({"name": "Example", "id": "app.example"}));
    let handle = base64url::decode(body["user"]["id"].as_str().unwrap()).unwrap();
    let hex = ada.user.to_string().replace('-', "");
    let expected: Vec<u8> = (0..16)
        .map(|n| u8::from_str_radix(&hex[2 * n..2 * n + 2], 16).unwrap())
        .collect();
    assert_eq!(handle, expected);
    assert_eq!(body["user"]["name"], "user1@example.com");
    assert_eq!(body["user"]["displayName"], "User 1");
    let challenge = base64url::decode(body["challenge"].as_str().unwrap()).unwrap();
    assert_eq!(challenge.len(), 32);
    assert_eq!(
        body["pubKeyCredParams"],
        json!([
            {"type": "public-key", "alg": -49},
            {"type": "public-key", "alg": -50},
            {"type": "public-key", "alg": -48},
        ])
    );
    assert_eq!(body["timeout"], 300_000);
    assert_eq!(body["excludeCredentials"], json!([]));
    assert_eq!(
        body["authenticatorSelection"],
        json!({"residentKey": "required", "requireResidentKey": true, "userVerification": "preferred"})
    );
    assert_eq!(body["attestation"], "none");
    assert_eq!(body["extensions"], json!({"credProps": true}));
}

#[test]
fn pky_9_the_options_of_a_user_with_no_address_have_the_name_of_the_user() {
    let world = World::new();
    let user = pqauth_testkit::fixtures::user_id(5);
    world.ports.store.insert_user(pqauth_core::user::User {
        id: user,
        email: None,
        email_verified_at: None,
        name: Some("Bob".to_owned()),
    });
    let bob = world.session(user, 5);
    let options = bob.options(&world);
    assert_eq!(options.body["user"]["name"], "Bob");
    assert_eq!(options.body["user"]["displayName"], "Bob");
}

#[test]
fn pky_9_user_verification_required_is_in_the_options_and_refuses_no_verification() {
    let world = World::with(|c| c.user_verification = UserVerification::Required);
    let ada = world.client(1);
    let options = ada.options(&world);
    let selection = &options.body["authenticatorSelection"];
    assert_eq!(selection["userVerification"], "required");
    let mut authenticator = Authenticator::new(1);
    authenticator.flags = UP;
    let answer = ada.verify(&world, &authenticator.create(&options.body), None);
    assert_eq!(answer.code(), DENIED);
    authenticator.flags = UP_UV_BE;
    let answer = ada.verify(&world, &authenticator.create(&options.body), None);
    assert_eq!(answer.status, 200, "{:?}", answer.body);
}

#[test]
fn pky_9_a_registration_stores_the_exact_cose_bytes_and_gives_the_record() {
    let world = World::new();
    let ada = world.client(1);
    let authenticator = Authenticator::new(1);
    let body = ada.register(&world, &authenticator);
    let stored = world.stored(ada.user);
    assert_eq!(stored.len(), 1);
    let passkey = &stored[0];
    assert_eq!(passkey.public_key, authenticator.cose_key());
    assert_eq!(passkey.credential_id, authenticator.credential_id);
    assert_eq!(passkey.algorithm, -49);
    assert_eq!(passkey.aaguid, authenticator.aaguid);
    assert!(passkey.user_verified_at_registration && passkey.backup_eligible);
    assert!(!passkey.backed_up);
    assert_eq!(passkey.name, "Passkey");
    let transports: Vec<&str> = passkey.transports.iter().map(String::as_str).collect();
    assert_eq!(transports, ["hybrid", "internal"]);
    assert_eq!(
        body,
        json!({
            "id": passkey.id.to_string(),
            "name": "Passkey",
            "algorithm": -49,
            "strength": "post_quantum",
            "backup_eligible": true,
            "backed_up": false,
            "created_at": world.now(),
            "last_used_at": null,
        })
    );
}

#[test]
fn pky_9_the_options_exclude_each_passkey_of_the_user_with_its_transports() {
    let world = World::new();
    let ada = world.client(1);
    ada.register(&world, &Authenticator::new(1));
    let options = ada.options(&world);
    let id = base64url::encode(&[1; 16]);
    assert_eq!(
        options.body["excludeCredentials"],
        json!([{"type": "public-key", "id": id, "transports": ["hybrid", "internal"]}])
    );
}

#[test]
fn pky_9_the_name_of_the_request_is_the_name_of_the_passkey() {
    let world = World::new();
    let ada = world.client(1);
    let options = ada.options(&world);
    let credential = Authenticator::new(1).create(&options.body);
    let answer = ada.verify(&world, &credential, Some(&"n".repeat(65)));
    assert_eq!(answer.code(), DENIED);
    let answer = ada.verify(&world, &credential, Some("Laptop"));
    assert_eq!(answer.body["name"], "Laptop");
}

#[test]
fn pky_4_pky_9_a_user_at_the_maximum_gets_conflict_and_no_challenge() {
    let world = World::with(|c| c.max_passkeys = 1);
    let ada = world.client(1);
    let options = ada.options(&world);
    // A second challenge of the user exists in the time of the first registration.
    let bob = world.client(2);
    bob.options(&world);
    ada.verify(&world, &Authenticator::new(1).create(&options.body), None);
    assert_eq!(open_challenges(&world), 1);
    let answer = ada.options(&world);
    assert_eq!(answer.code(), (409, "conflict"));
    assert_eq!(open_challenges(&world), 1);
}

#[test]
fn pky_4_pky_9_the_batch_refuses_a_passkey_above_the_maximum() {
    let world = World::with(|c| c.max_passkeys = 1);
    let ada = world.client(1);
    let options = ada.options(&world);
    // A different registration writes a passkey after the options.
    let mut other = world.stored(ada.user);
    assert_eq!(other, []);
    let bob = world.client(2);
    bob.register(&world, &Authenticator::new(2));
    let mut passkey = world.stored(bob.user).remove(0);
    passkey.id = pqauth_types::PasskeyId::new(world.now(), [9; 10]).unwrap();
    passkey.user_id = ada.user;
    passkey.credential_id = vec![9; 16];
    let created = world.ports.store.create_passkey(&passkey, 1);
    pqauth_testkit::now_or_never(created).unwrap().unwrap();
    other = world.stored(ada.user);
    assert_eq!(other.len(), 1);
    let answer = ada.verify(&world, &Authenticator::new(1).create(&options.body), None);
    assert_eq!(answer.code(), (409, "conflict"));
    assert_eq!(world.stored(ada.user).len(), 1);
}

#[test]
fn pky_9_a_new_request_ends_the_earlier_challenge_of_the_user() {
    let world = World::new();
    let ada = world.client(1);
    let first = ada.options(&world);
    let second = ada.options(&world);
    let authenticator = Authenticator::new(1);
    let answer = ada.verify(&world, &authenticator.create(&first.body), None);
    assert_eq!(answer.code(), INVALID_TOKEN);
    let answer = ada.verify(&world, &authenticator.create(&second.body), None);
    assert_eq!(answer.status, 200, "{:?}", answer.body);
}

#[test]
fn pky_9_one_challenge_creates_a_maximum_of_one_passkey() {
    let world = World::new();
    let ada = world.client(1);
    let options = ada.options(&world);
    let answer = ada.verify(&world, &Authenticator::new(1).create(&options.body), None);
    assert_eq!(answer.status, 200);
    let answer = ada.verify(&world, &Authenticator::new(2).create(&options.body), None);
    assert_eq!(answer.code(), INVALID_TOKEN);
    assert_eq!(world.stored(ada.user).len(), 1);
}

#[test]
fn pky_9_ses_11_a_deny_between_the_checks_and_the_write_gives_invalid_token() {
    let world = World::new();
    let ada = world.client(1);
    let options = ada.options(&world);
    let store = world.ports.store.clone();
    let (user, now) = (ada.user, world.now());
    world.hooks.before_write(move || {
        let denied = pqauth_testkit::now_or_never(store.deny_sign_ins(user, now));
        denied.unwrap().unwrap();
    });
    let answer = ada.verify(&world, &Authenticator::new(1).create(&options.body), None);
    assert_eq!(answer.code(), INVALID_TOKEN);
    assert_eq!(world.stored(ada.user), []);
    assert_eq!(world.passkey_events(), []);
}

#[test]
fn pky_9_an_expired_challenge_gives_invalid_token() {
    let world = World::new();
    let ada = world.client(1);
    let options = ada.options(&world);
    world.advance(300);
    let answer = ada.verify(&world, &Authenticator::new(1).create(&options.body), None);
    assert_eq!(answer.code(), INVALID_TOKEN);
}

#[test]
fn pky_9_the_batch_examines_the_expiry_at_the_time_of_the_write() {
    let world = World::new();
    let ada = world.client(1);
    let options = ada.options(&world);
    // The challenge expires while the server finds it.
    let clock = world.ports.clock.clone();
    world
        .hooks
        .after_find_challenge(move || clock.advance(core::time::Duration::from_secs(300)));
    let answer = ada.verify(&world, &Authenticator::new(1).create(&options.body), None);
    assert_eq!(answer.code(), INVALID_TOKEN);
    assert_eq!(world.stored(ada.user), []);
}

#[test]
fn pky_9_an_unknown_challenge_and_a_challenge_of_a_different_user_give_invalid_token() {
    let world = World::new();
    let ada = world.client(1);
    let bob = world.client(2);
    let of_bob = bob.options(&world);
    let authenticator = Authenticator::new(1);
    let answer = ada.verify(&world, &authenticator.create(&of_bob.body), None);
    assert_eq!(answer.code(), INVALID_TOKEN);
    ada.options(&world);
    let unknown = json!({"challenge": base64url::encode(&[9; 32])});
    let answer = ada.verify(&world, &authenticator.create(&unknown), None);
    assert_eq!(answer.code(), INVALID_TOKEN);
    // The challenge of the other user is still open.
    let answer = bob.verify(&world, &authenticator.create(&of_bob.body), None);
    assert_eq!(answer.status, 200, "{:?}", answer.body);
}

#[test]
fn pky_9_a_credential_that_exists_gives_already_exists_also_for_a_different_user() {
    let world = World::new();
    let ada = world.client(1);
    let bob = world.client(2);
    ada.register(&world, &Authenticator::new(1));
    for client in [&ada, &bob] {
        let options = client.options(&world);
        let answer = client.verify(&world, &Authenticator::new(1).create(&options.body), None);
        assert_eq!(answer.code(), (409, "already_exists"));
    }
}

#[test]
fn pky_9_the_two_routes_must_have_a_fresh_session() {
    let world = World::new();
    let ada = world.client(1);
    let options = ada.options(&world);
    world.advance(DAY);
    let answer = ada.options(&world);
    assert_eq!(answer.code(), (403, "reauthentication_required"));
    let answer = ada.verify(&world, &Authenticator::new(1).create(&options.body), None);
    assert_eq!(answer.code(), (403, "reauthentication_required"));
}

/// Changes the response of a correct registration with `change`, and gives the answer.
fn changed(
    world: &World,
    name: &str,
    change: impl FnOnce(&mut Authenticator, &mut Value, &str),
) -> Value {
    let ada = world.client(1);
    let options = ada.options(world);
    let mut authenticator = Authenticator::new(1);
    let challenge = options.body["challenge"].as_str().unwrap().to_owned();
    let mut credential = authenticator.create(&options.body);
    change(&mut authenticator, &mut credential, &challenge);
    let answer = ada.verify(world, &credential, None);
    assert_eq!(answer.code(), DENIED, "{name}: {:?}", answer.body);
    // The checks come before the claim. Thus the challenge is still open.
    let answer = ada.verify(world, &Authenticator::new(1).create(&options.body), None);
    assert_eq!(answer.status, 200, "{name}: {:?}", answer.body);
    answer.body
}

/// Gives the response of `authenticator` with the client data `json`.
fn with_client_data(authenticator: &Authenticator, json: &str) -> Value {
    authenticator.response(json.as_bytes())
}

#[test]
fn pky_9_a_response_that_fails_a_check_gives_validation_failed_before_the_claim() {
    type Change = fn(&mut Authenticator, &mut Value, &str);
    let cases: [(&str, Change); 14] = [
        ("type", |_, c, _| c["type"] = json!("password")),
        ("id", |_, c, _| c["id"] = json!(base64url::encode(&[7; 16]))),
        ("raw id", |_, c, _| {
            c["rawId"] = json!(base64url::encode(&[7; 16]));
        }),
        ("id base64", |_, c, _| c["id"] = json!("AQ==")),
        ("rk", |_, c, _| {
            c["clientExtensionResults"] = json!({"credProps": {"rk": false}});
        }),
        ("origin", |a, c, challenge| {
            a.origin = "https://evil.example".to_owned();
            *c = a.response(&a.client_data(challenge));
        }),
        ("rp id", |a, c, challenge| {
            a.rp_id = "evil.example".to_owned();
            *c = a.response(&a.client_data(challenge));
        }),
        ("no user presence", |a, c, challenge| {
            a.flags = 0x04;
            *c = a.response(&a.client_data(challenge));
        }),
        ("get", |a, c, challenge| {
            let json = format!(
                r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"https://app.example"}}"#
            );
            *c = with_client_data(a, &json);
        }),
        ("cross origin", |a, c, challenge| {
            let json = format!(
                r#"{{"type":"webauthn.create","challenge":"{challenge}","origin":"https://app.example","crossOrigin":true}}"#
            );
            *c = with_client_data(a, &json);
        }),
        ("top origin", |a, c, challenge| {
            let json = format!(
                r#"{{"type":"webauthn.create","challenge":"{challenge}","origin":"https://app.example","topOrigin":"https://app.example"}}"#
            );
            *c = with_client_data(a, &json);
        }),
        ("transports", |_, c, _| {
            let many: Vec<String> = (0..17).map(|n| format!("t{n}")).collect();
            c["response"]["transports"] = json!(many);
        }),
        ("transport", |_, c, _| {
            c["response"]["transports"] = json!([""]);
        }),
        ("attestation object", |_, c, _| {
            c["response"]["attestationObject"] = json!(base64url::encode(&[0xa0]));
        }),
    ];
    for (name, change) in cases {
        let world = World::new();
        changed(&world, name, change);
    }
}

#[test]
fn pky_9_a_failed_check_names_the_check_and_not_the_data_of_the_request() {
    let world = World::new();
    let ada = world.client(1);
    let options = ada.options(&world);
    let mut authenticator = Authenticator::new(1);
    authenticator.origin = "https://secret-origin.example".to_owned();
    let answer = ada.verify(&world, &authenticator.create(&options.body), None);
    assert_eq!(answer.code(), DENIED);
    let text = answer.body.to_string();
    assert!(text.contains("origin is not permitted"), "{text}");
    assert!(!text.contains("secret-origin"), "{text}");
}

#[test]
fn pky_9_the_server_ignores_unknown_members_and_the_members_that_repeat_the_key() {
    let world = World::new();
    let ada = world.client(1);
    let options = ada.options(&world);
    let mut credential = Authenticator::new(1).create(&options.body);
    credential["response"]["publicKey"] = json!("not a key");
    credential["response"]["publicKeyAlgorithm"] = json!(-7);
    credential["response"]["authenticatorData"] = json!([1, 2]);
    credential["response"]["other"] = json!({"x": null});
    credential["authenticatorAttachment"] = Value::Null;
    credential["unknown"] = json!([true]);
    credential["clientExtensionResults"] = json!({"other": 1});
    let answer = ada.verify(&world, &credential, None);
    assert_eq!(answer.status, 200, "{:?}", answer.body);
    assert_eq!(world.stored(ada.user)[0].algorithm, -49);
}

#[test]
fn pky_9_a_missing_cred_props_and_missing_transports_are_accepted() {
    let world = World::new();
    let ada = world.client(1);
    let options = ada.options(&world);
    let mut credential = Authenticator::new(1).create(&options.body);
    let object = credential.as_object_mut().unwrap();
    object.remove("clientExtensionResults");
    credential["response"]
        .as_object_mut()
        .unwrap()
        .remove("transports");
    let answer = ada.verify(&world, &credential, None);
    assert_eq!(answer.status, 200, "{:?}", answer.body);
    assert!(world.stored(ada.user)[0].transports.is_empty());
}

#[test]
fn pky_9_a_member_of_a_wrong_type_gives_validation_failed() {
    let world = World::new();
    let ada = world.client(1);
    let options = ada.options(&world);
    let mut credential = Authenticator::new(1).create(&options.body);
    credential["response"]["transports"] = json!("usb");
    let answer = ada.verify(&world, &credential, None);
    assert_eq!(answer.code(), DENIED);
    let answer = ada.send(
        &world,
        http::Method::POST,
        "/v1/passkeys/registration/verify",
        &json!({"name": "x"}),
    );
    assert_eq!(answer.code(), DENIED);
}
