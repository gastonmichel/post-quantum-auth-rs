//! The sign-up with a passkey and no password through the HTTP kernel with the memory store
//! (PKY-13).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use pqauth_codec::base64url;
use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_crypto::digest::sha256;
use serde_json::json;
use world::sign_up::Link;
use world::{Authenticator, World};

const ADA: &str = "ada@example.com";
const INVALID_TOKEN: (u16, &str) = (401, "invalid_token");
const GOOD: &str = "correct horse battery staple";

/// Gives the 16 bytes of the text form of an identifier.
fn id_bytes(text: &str) -> Vec<u8> {
    let hex = text.replace('-', "");
    (0..16)
        .map(|n| u8::from_str_radix(&hex[2 * n..2 * n + 2], 16).unwrap())
        .collect()
}

/// Gives the challenges of the store with the purpose `purpose`.
fn challenges(world: &World, purpose: ChallengePurpose) -> Vec<Challenge> {
    let mut found = world.ports.store.challenges();
    found.retain(|c| c.purpose == purpose);
    found
}

/// Gives the challenge of the only link of the store.
fn link_challenge(world: &World) -> Challenge {
    let mut links = challenges(world, ChallengePurpose::EmailVerification);
    assert_eq!(links.len(), 1);
    links.pop().unwrap()
}

#[test]
fn pky_13_the_two_routes_give_404_when_the_setting_is_off() {
    let world = World::sign_up_with(|c| c.sign_up_with_passkey = false, |_| {}, |b| b);
    let link = world.start_sign_up(ADA, None);
    let options = world.sign_up_options(&link);
    assert_eq!(options.answer.status, 404, "{:?}", options.answer.body);
    let credential = Authenticator::new(1).create(&json!({"challenge": "AA"}));
    let verify = world.sign_up_verify(&link, &credential, None);
    assert_eq!(verify.answer.status, 404, "{:?}", verify.answer.body);
    assert!(challenges(&world, ChallengePurpose::PasskeySignUp).is_empty());
}

#[test]
fn pky_13_the_options_have_the_values_of_pky_9() {
    let world = World::sign_up();
    let link = world.start_sign_up(ADA, Some("Ada"));
    let options = world.sign_up_options(&link);
    assert_eq!(options.answer.status, 200, "{:?}", options.answer.body);
    let body = &options.answer.body;
    assert_eq!(body["rp"], json!({"name": "Example", "id": "app.example"}));
    let handle = base64url::decode(body["user"]["id"].as_str().unwrap()).unwrap();
    assert_eq!(handle.len(), 16);
    assert_eq!(body["user"]["name"], ADA);
    assert_eq!(body["user"]["displayName"], "Ada");
    // PKY-13: the list of algorithms has only ML-DSA.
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
    // The flow has no cookie of its own: the cookie of the link binds the browser.
    assert!(options.cookies.is_empty(), "{:?}", options.cookies);
}

#[test]
fn pky_13_with_no_name_the_display_name_is_the_address() {
    let world = World::sign_up();
    let link = world.start_sign_up(ADA, None);
    let options = world.sign_up_options(&link);
    assert_eq!(options.answer.body["user"]["displayName"], ADA);
}

#[test]
fn pky_13_the_challenge_has_32_random_bytes_the_new_user_and_the_link_challenge() {
    let world = World::sign_up();
    let link = world.start_sign_up(ADA, None);
    let options = world.sign_up_options(&link).answer.body;
    let bytes = base64url::decode(options["challenge"].as_str().unwrap()).unwrap();
    assert_eq!(bytes.len(), 64);
    let handle = base64url::decode(options["user"]["id"].as_str().unwrap()).unwrap();
    assert_eq!(&bytes[32..48], handle.as_slice());
    let of_link = link_challenge(&world);
    assert_eq!(&bytes[48..64], id_bytes(&of_link.id.to_string()).as_slice());
    let written = challenges(&world, ChallengePurpose::PasskeySignUp);
    let [challenge] = written.as_slice() else {
        panic!("{written:?}");
    };
    // PKY-13: the store holds only the digest of all the bytes. The challenge has no user.
    let stored = challenge.secret_digest.as_ref().unwrap();
    assert_eq!(*stored.as_bytes(), sha256(&bytes));
    assert_eq!(challenge.user_id, None);
    assert_eq!(challenge.max_attempts, 1);
    assert_eq!(challenge.consumed_at, None);
    // A second request gives different random bytes and a different user.
    let second = world.sign_up_options(&link).answer.body;
    let again = base64url::decode(second["challenge"].as_str().unwrap()).unwrap();
    assert_ne!(&again[..32], &bytes[..32]);
    assert_ne!(second["user"]["id"], options["user"]["id"]);
}

#[test]
fn pky_13_the_challenge_lives_five_minutes_and_not_longer_than_the_link() {
    let world = World::sign_up();
    let link = world.start_sign_up(ADA, None);
    let now = world.now();
    assert_eq!(world.sign_up_options(&link).answer.status, 200);
    let first = challenges(&world, ChallengePurpose::PasskeySignUp)
        .pop()
        .unwrap();
    assert_eq!(
        first.expires_at.unix_micros() - now.unix_micros(),
        300_000_000
    );
    // The link has two minutes more.
    world.advance(58 * 60);
    let options = world.sign_up_options(&link);
    assert_eq!(options.answer.status, 200, "{:?}", options.answer.body);
    assert_eq!(options.answer.body["timeout"], 120_000);
    let mut written = challenges(&world, ChallengePurpose::PasskeySignUp);
    written.retain(|c| c.id != first.id);
    assert_eq!(written[0].expires_at, link_challenge(&world).expires_at);
}

#[test]
fn pky_13_one_link_can_have_more_than_one_open_challenge() {
    let world = World::sign_up();
    let link = world.start_sign_up(ADA, None);
    for _ in 0..3 {
        assert_eq!(world.sign_up_options(&link).answer.status, 200);
    }
    let open = challenges(&world, ChallengePurpose::PasskeySignUp);
    let open = open.iter().filter(|c| c.expires_at > world.now());
    assert_eq!(open.count(), 3);
}

#[test]
fn pky_13_the_options_do_not_use_the_link() {
    let world = World::sign_up();
    let link = world.start_sign_up(ADA, None);
    assert_eq!(world.sign_up_options(&link).answer.status, 200);
    assert_eq!(link_challenge(&world).consumed_at, None);
    let body = json!({"token": link.token, "password": GOOD});
    let verified = world.link_request(&link, "/v1/email/verify", &body);
    assert_eq!(verified.answer.status, 200, "{:?}", verified.answer.body);
}

/// Gives the code of the options of `link`, and makes sure that the request wrote no challenge.
fn options_code(world: &World, link: &Link) -> (u16, String) {
    let options = world.sign_up_options(link);
    assert!(challenges(world, ChallengePurpose::PasskeySignUp).is_empty());
    let (status, code) = options.answer.code();
    (status, code.to_owned())
}

#[test]
fn pky_13_an_error_of_the_link_has_the_code_of_crd_4() {
    let world = World::sign_up();
    let link = world.start_sign_up(ADA, None);
    for token in ["", "pqc_abc", "not a token"] {
        let wrong = Link {
            binding: link.binding.clone(),
            token: token.to_owned(),
        };
        let code = options_code(&world, &wrong);
        assert_eq!((code.0, code.1.as_str()), INVALID_TOKEN, "{token}");
    }
    // A link that a newer message replaced, and a link that expired.
    let newer = world.start_sign_up(ADA, None);
    let code = options_code(&world, &link);
    assert_eq!(code.1, "challenge_expired");
    world.advance(3_600);
    assert_eq!(options_code(&world, &newer).1, "challenge_expired");
}

#[test]
fn pky_13_a_used_link_gives_challenge_consumed() {
    let world = World::sign_up();
    let link = world.start_sign_up(ADA, None);
    let body = json!({"token": link.token, "password": GOOD});
    let verified = world.link_request(&link, "/v1/email/verify", &body);
    assert_eq!(verified.answer.status, 200, "{:?}", verified.answer.body);
    assert_eq!(options_code(&world, &link).1, "challenge_consumed");
}

#[test]
fn pky_13_the_link_of_an_existing_user_gives_invalid_token() {
    let world = World::sign_up();
    world.unverified_password_user(1, GOOD);
    let body = json!({"email": "user1@example.com", "password": GOOD});
    let signed_in = world.anonymous("/v1/sign-in/password", &body, None);
    assert_eq!(signed_in.answer.code().1, "email_not_verified");
    let existing = Link {
        binding: None,
        token: world.link_token(),
    };
    let code = options_code(&world, &existing);
    assert_eq!((code.0, code.1.as_str()), INVALID_TOKEN);
}
