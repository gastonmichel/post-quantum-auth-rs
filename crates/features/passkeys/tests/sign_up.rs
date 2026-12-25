//! The sign-up with a passkey and no password through the HTTP kernel with the memory store
//! (PKY-13).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::sync::{Arc, Mutex};

use http::Method;
use pqauth_codec::base64url;
use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::events::{EventKind, Principal};
use pqauth_core::hooks::{
    HookDecision, HookError, Hooks, Refusal, UserCreating, UserCreatingChanges,
};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::ports::BoxFuture;
use pqauth_core::user::{User, UserStore as _};
use pqauth_core::users::SignUpMode;
use pqauth_core::{Caller, Cx};
use pqauth_credentials::store::CredentialStore as _;
use pqauth_crypto::digest::sha256;
use pqauth_organizations::{OrganizationsConfig, OrganizationsFeature};
use pqauth_passkeys::UserVerification;
use pqauth_testkit::{Invited, now_or_never};
use pqauth_types::{Email, SessionId, Timestamp, UserId};
use serde_json::{Value, json};
use world::authenticator::UP;
use world::sign_up::Link;
use world::{Anonymous, AskTotp, Authenticator, Client, World};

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
    let world = World::sign_up_with(|c| c.sign_up_with_passkey = false, |_| {}, |b, _| b);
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

// The verify route (PKY-13).

const BOB: &str = "bob@example.com";
const SESSION: &str = "__Host-pqauth.session";

/// Gives the identifier of the 16 bytes `bytes`.
fn id_text(bytes: &[u8]) -> String {
    let hex: String = bytes
        .iter()
        .flat_map(|b| [b >> 4, b & 15])
        .map(|n| char::from_digit(n.into(), 16).unwrap())
        .collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

/// Gives the new user of the creation options `options`.
fn new_user(options: &Value) -> UserId {
    let handle = base64url::decode(options["user"]["id"].as_str().unwrap()).unwrap();
    id_text(&handle).parse().unwrap()
}

/// Asks for the options in the browser of `link`, and gives them.
fn options(world: &World, link: &Link) -> Value {
    let options = world.sign_up_options(link);
    assert_eq!(options.answer.status, 200, "{:?}", options.answer.body);
    options.answer.body
}

/// Signs up with a passkey of `authenticator` in the browser of `link`. Gives the response
/// and the new user of the options.
fn passkey_sign_up(
    world: &World,
    link: &Link,
    authenticator: &Authenticator,
) -> (Anonymous, UserId) {
    let options = options(world, link);
    let credential = authenticator.create(&options);
    (
        world.sign_up_verify(link, &credential, None),
        new_user(&options),
    )
}

fn find_user(world: &World, id: UserId) -> Option<User> {
    now_or_never(world.ports.store.find_user(id))
        .unwrap()
        .unwrap()
}

/// Makes sure that the response is the error `expected`, that the store has no user `user`
/// and no passkey of `authenticator`, and that the link stays valid.
fn refused(world: &World, link: &Link, reply: &Anonymous, user: UserId, expected: (u16, &str)) {
    assert_eq!(reply.answer.code(), expected, "{:?}", reply.answer.body);
    assert!(reply.cookie(SESSION).is_none());
    assert_eq!(find_user(world, user), None);
    assert_eq!(world.stored(user), []);
    // PKY-13: an error of a check keeps the link valid.
    assert_eq!(world.sign_up_options(link).answer.status, 200);
}

#[test]
fn pky_13_the_browser_that_signed_up_gets_the_user_and_a_session() {
    let world = World::sign_up();
    let link = world.start_sign_up(ADA, Some("Ada"));
    let (reply, user) = passkey_sign_up(&world, &link, &Authenticator::new(1));
    assert_eq!(reply.answer.status, 200, "{:?}", reply.answer.body);
    let body = &reply.answer.body;
    assert_eq!(body["status"], "complete");
    assert_eq!(
        body["user"],
        json!({"id": user.to_string(), "email": ADA, "email_verified": true, "name": "Ada"})
    );
    // PKY-10: the method is passkey, and the user verification gives the assurance 2.
    assert_eq!(body["session"]["methods"], json!(["passkey"]));
    assert_eq!(body["session"]["assurance"], 2);
    assert!(reply.cookie(SESSION).is_some());
    // The address is verified, and the user has no password.
    let stored = find_user(&world, user).unwrap();
    assert_eq!(stored.email_verified_at, Some(world.now()));
    let password = now_or_never(world.ports.store.find_password(user)).unwrap();
    assert_eq!(password, Ok(None));
    let [passkey] = world.stored(user).try_into().unwrap();
    assert_eq!(passkey.credential_id, vec![1; 16]);
    assert_eq!(passkey.algorithm, -49);
    assert_eq!(passkey.name, "Passkey");
    assert!(passkey.user_verified_at_registration);
    // One batch claimed the link and the challenge.
    assert!(link_challenge(&world).consumed_at.is_some());
    let claimed = challenges(&world, ChallengePurpose::PasskeySignUp);
    assert!(
        claimed.iter().all(|c| c.consumed_at.is_some()),
        "{claimed:?}"
    );
}

#[test]
fn pky_13_the_name_of_the_request_is_the_name_of_the_passkey() {
    let world = World::sign_up();
    let link = world.start_sign_up(ADA, None);
    let options = options(&world, &link);
    let credential = Authenticator::new(1).create(&options);
    let reply = world.sign_up_verify(&link, &credential, Some("Laptop"));
    assert_eq!(reply.answer.status, 200, "{:?}", reply.answer.body);
    let user = new_user(&options);
    assert_eq!(world.stored(user)[0].name, "Laptop");
    // With no name in the link, the user has no name.
    assert_eq!(find_user(&world, user).unwrap().name, None);
}

#[test]
fn pky_13_a_different_browser_gets_the_user_and_no_session() {
    let world = World::sign_up();
    let link = world.start_sign_up(ADA, None).elsewhere();
    let (reply, user) = passkey_sign_up(&world, &link, &Authenticator::new(1));
    assert_eq!(reply.answer.status, 200, "{:?}", reply.answer.body);
    assert_eq!(reply.answer.body["status"], "verified");
    assert_eq!(reply.answer.body["user"]["id"], user.to_string());
    assert!(reply.answer.body.get("session").is_none());
    assert!(reply.cookie(SESSION).is_none());
    assert_eq!(world.stored(user).len(), 1);
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn pky_13_a_bearer_client_gets_the_user_and_no_session() {
    let world = World::sign_up();
    let link = world.start_sign_up(ADA, None);
    let body = json!({"token": link.token});
    let options = world.native("/v1/sign-up/passkey/options", &body);
    assert_eq!(options.answer.status, 200, "{:?}", options.answer.body);
    let credential = Authenticator::new(1).create(&options.answer.body);
    let body = json!({"token": link.token, "credential": credential});
    let reply = world.native("/v1/sign-up/passkey/verify", &body);
    assert_eq!(reply.answer.status, 200, "{:?}", reply.answer.body);
    assert_eq!(reply.answer.body["status"], "verified");
    let user = new_user(&options.answer.body);
    assert_eq!(reply.answer.body["user"]["id"], user.to_string());
    assert!(reply.answer.body.get("session").is_none());
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn pky_13_with_no_automatic_sign_in_the_status_is_verified() {
    let world = World::sign_up_with(|_| {}, |c| c.auto_sign_in = false, |b, _| b);
    let link = world.start_sign_up(ADA, None);
    let (reply, user) = passkey_sign_up(&world, &link, &Authenticator::new(1));
    assert_eq!(
        reply.answer.body["status"], "verified",
        "{:?}",
        reply.answer.body
    );
    assert!(reply.cookie(SESSION).is_none());
    assert_eq!(world.stored(user).len(), 1);
}

#[test]
fn pky_13_a_passkey_without_user_verification_signs_in_at_assurance_1() {
    let world = World::sign_up();
    let link = world.start_sign_up(ADA, None);
    let mut authenticator = Authenticator::new(1);
    authenticator.flags = UP;
    let (reply, user) = passkey_sign_up(&world, &link, &authenticator);
    assert_eq!(reply.answer.status, 200, "{:?}", reply.answer.body);
    assert_eq!(reply.answer.body["session"]["assurance"], 1);
    assert!(!world.stored(user)[0].user_verified_at_registration);
}

#[test]
fn pky_13_the_setting_required_refuses_a_passkey_without_user_verification() {
    let world = World::sign_up_with(
        |c| c.user_verification = UserVerification::Required,
        |_| {},
        |b, _| b,
    );
    let link = world.start_sign_up(ADA, None);
    let mut authenticator = Authenticator::new(1);
    authenticator.flags = UP;
    let (reply, user) = passkey_sign_up(&world, &link, &authenticator);
    refused(&world, &link, &reply, user, (422, "validation_failed"));
}

/// Gives the name of the type of each event, with no value.
fn event_kinds(world: &World) -> Vec<String> {
    let events = world.events.events();
    events
        .iter()
        .map(|event| {
            let text = format!("{:?}", event.kind);
            let end = text.find(['(', ' ', '{']).unwrap_or(text.len());
            text[..end].to_owned()
        })
        .collect()
}

#[test]
fn pky_13_the_events_are_those_of_a_password_sign_up_and_passkey_created() {
    let password = World::sign_up();
    let link = password.start_sign_up(ADA, None);
    let body = json!({"token": link.token, "password": GOOD});
    let verified = password.link_request(&link, "/v1/email/verify", &body);
    assert_eq!(verified.answer.status, 200, "{:?}", verified.answer.body);

    let world = World::sign_up();
    let link = world.start_sign_up(ADA, None);
    let (reply, user) = passkey_sign_up(&world, &link, &Authenticator::new(1));
    assert_eq!(reply.answer.status, 200, "{:?}", reply.answer.body);
    let mut kinds = event_kinds(&world);
    let created = kinds
        .iter()
        .filter(|kind| *kind == "PasskeyCreated")
        .count();
    assert_eq!(created, 1, "{kinds:?}");
    kinds.retain(|kind| kind != "PasskeyCreated");
    assert_eq!(kinds, event_kinds(&password));
    let event = world.passkey_events().pop().unwrap();
    assert!(
        matches!(event.kind, EventKind::PasskeyCreated(_)),
        "{event:?}"
    );
    assert_eq!(event.subject, Some(Principal::from(user)));
    // PKY-13: no PasskeyChanged, because the person just used the mailbox.
    let notices = world.messages().into_iter();
    let mut notices = notices.filter(|m| matches!(m, OutboundEmail::PasskeyChanged(_)));
    assert!(notices.next().is_none());
}

#[test]
fn pky_13_two_verify_requests_at_the_same_time_for_one_link_give_one_user() {
    let world = Arc::new(World::sign_up());
    let link = world.start_sign_up(ADA, None);
    let first = options(&world, &link);
    let second = options(&world, &link);
    let result = Arc::new(Mutex::new(None));
    let step = {
        let (world, link, result) = (Arc::clone(&world), link.clone(), Arc::clone(&result));
        let credential = Authenticator::new(2).create(&second);
        move || {
            let reply = world.sign_up_verify(&link, &credential, None);
            *result.lock().unwrap() = Some(reply.answer.status);
        }
    };
    // The second request runs between the checks of the first request and its batch.
    world.hooks.before_write(step);
    let credential = Authenticator::new(1).create(&first);
    let reply = world.sign_up_verify(&link, &credential, None);
    assert_eq!(*result.lock().unwrap(), Some(200));
    assert_eq!(
        reply.answer.code(),
        (410, "challenge_consumed"),
        "{:?}",
        reply.answer.body
    );
    assert_eq!(find_user(&world, new_user(&first)), None);
    assert!(find_user(&world, new_user(&second)).is_some());
}

#[test]
fn pky_13_a_password_and_a_passkey_at_the_same_time_give_one_user_with_one_of_the_two() {
    let world = Arc::new(World::sign_up());
    let link = world.start_sign_up(ADA, None);
    let options = options(&world, &link);
    let result = Arc::new(Mutex::new(None));
    let step = {
        let (world, link, result) = (Arc::clone(&world), link.clone(), Arc::clone(&result));
        move || {
            let body = json!({"token": link.token, "password": GOOD});
            let reply = world.link_request(&link, "/v1/email/verify", &body);
            *result.lock().unwrap() = Some(reply.answer.body);
        }
    };
    world.hooks.before_write(step);
    let credential = Authenticator::new(1).create(&options);
    let reply = world.sign_up_verify(&link, &credential, None);
    assert_eq!(
        reply.answer.code(),
        (410, "challenge_consumed"),
        "{:?}",
        reply.answer.body
    );
    let by_password = result.lock().unwrap().take().unwrap();
    let id: UserId = by_password["user"]["id"].as_str().unwrap().parse().unwrap();
    let password = now_or_never(world.ports.store.find_password(id)).unwrap();
    assert!(password.unwrap().is_some());
    assert_eq!(world.stored(id), []);
    assert_eq!(find_user(&world, new_user(&options)), None);

    // In the other sequence, the passkey uses the link, and the password gets no account.
    let world = World::sign_up();
    let link = world.start_sign_up(ADA, None);
    let (reply, user) = passkey_sign_up(&world, &link, &Authenticator::new(1));
    assert_eq!(reply.answer.status, 200, "{:?}", reply.answer.body);
    let body = json!({"token": link.token, "password": GOOD});
    let late = world.link_request(&link, "/v1/email/verify", &body);
    assert_eq!(
        late.answer.code().1,
        "challenge_consumed",
        "{:?}",
        late.answer.body
    );
    let password = now_or_never(world.ports.store.find_password(user)).unwrap();
    assert_eq!(password, Ok(None));
}

#[test]
fn pky_13_a_link_that_a_newer_sign_up_message_replaced_gives_challenge_expired() {
    let world = World::sign_up();
    let link = world.start_sign_up(ADA, None);
    let options = options(&world, &link);
    world.start_sign_up(ADA, None);
    let credential = Authenticator::new(1).create(&options);
    let reply = world.sign_up_verify(&link, &credential, None);
    assert_eq!(
        reply.answer.code(),
        (410, "challenge_expired"),
        "{:?}",
        reply.answer.body
    );
    assert_eq!(find_user(&world, new_user(&options)), None);
}

#[test]
fn pky_13_a_link_that_expires_between_the_checks_and_the_batch_gives_challenge_expired() {
    let world = Arc::new(World::sign_up());
    let link = world.start_sign_up(ADA, None);
    let options = options(&world, &link);
    let later = Arc::clone(&world);
    world
        .hooks
        .after_find_challenge(move || later.advance(3_600));
    let credential = Authenticator::new(1).create(&options);
    let reply = world.sign_up_verify(&link, &credential, None);
    assert_eq!(
        reply.answer.code(),
        (410, "challenge_expired"),
        "{:?}",
        reply.answer.body
    );
    assert_eq!(find_user(&world, new_user(&options)), None);
}

#[test]
fn pky_13_a_challenge_that_expires_between_the_checks_and_the_batch_gives_invalid_token() {
    let world = Arc::new(World::sign_up());
    let link = world.start_sign_up(ADA, None);
    let options = options(&world, &link);
    let later = Arc::clone(&world);
    world.hooks.after_find_challenge(move || later.advance(301));
    let credential = Authenticator::new(1).create(&options);
    let reply = world.sign_up_verify(&link, &credential, None);
    refused(&world, &link, &reply, new_user(&options), INVALID_TOKEN);
}

#[test]
fn pky_13_a_challenge_of_link_a_with_the_token_of_link_b_gives_invalid_token() {
    let world = World::sign_up();
    let ada = world.start_sign_up(ADA, None);
    let bob = world.start_sign_up(BOB, None);
    let options = options(&world, &ada);
    let credential = Authenticator::new(1).create(&options);
    let reply = world.sign_up_verify(&bob, &credential, None);
    refused(&world, &bob, &reply, new_user(&options), INVALID_TOKEN);
    // The challenge stays open for its own link.
    let reply = world.sign_up_verify(&ada, &credential, None);
    assert_eq!(reply.answer.status, 200, "{:?}", reply.answer.body);
}

#[test]
fn pky_13_a_challenge_of_a_registration_or_of_a_sign_in_gives_invalid_token() {
    let world = World::sign_up();
    let link = world.start_sign_up(ADA, None);
    let registration = world.client(1).options(&world).body;
    let sign_in = world.sign_in_options().answer.body;
    for other in [registration, sign_in] {
        let credential = Authenticator::new(2).create(&other);
        let reply = world.sign_up_verify(&link, &credential, None);
        assert_eq!(
            reply.answer.code(),
            INVALID_TOKEN,
            "{:?}",
            reply.answer.body
        );
    }
    assert_eq!(link_challenge(&world).consumed_at, None);
}

#[test]
fn pky_13_a_response_whose_identifiers_were_changed_gives_invalid_token() {
    let world = World::sign_up();
    let link = world.start_sign_up(ADA, None);
    let options = options(&world, &link);
    let bytes = base64url::decode(options["challenge"].as_str().unwrap()).unwrap();
    let authenticator = Authenticator::new(1);
    // A different user, and a different link challenge.
    for index in [40, 56] {
        let mut changed = bytes.clone();
        changed[index] ^= 1;
        let client_data = authenticator.client_data(&base64url::encode(&changed));
        let reply = world.sign_up_verify(&link, &authenticator.response(&client_data), None);
        assert_eq!(reply.answer.code(), INVALID_TOKEN, "{index}");
    }
    let reply = world.sign_up_verify(&link, &authenticator.create(&options), None);
    assert_eq!(reply.answer.status, 200, "{:?}", reply.answer.body);
}

#[test]
fn pky_13_an_es256_key_is_refused() {
    let world = World::sign_up();
    let link = world.start_sign_up(ADA, None);
    let mut authenticator = Authenticator::new(1);
    // The ES256 key of WebAuthn, section 16.2: {1: 2, 3: -7, -1: 1, -2: x, -3: y}.
    let mut key = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
    key.extend([0x11; 32]);
    key.extend([0x22, 0x58, 0x20]);
    key.extend([0x33; 32]);
    authenticator.other_key = Some(key);
    let (reply, user) = passkey_sign_up(&world, &link, &authenticator);
    refused(&world, &link, &reply, user, (422, "validation_failed"));
}

#[test]
fn pky_13_an_existing_credential_id_gives_already_exists_and_keeps_the_link() {
    let world = World::sign_up();
    let ada = world.client(9);
    ada.register(&world, &Authenticator::new(1));
    let link = world.start_sign_up(ADA, None);
    let (reply, user) = passkey_sign_up(&world, &link, &Authenticator::new(1));
    refused(&world, &link, &reply, user, (409, "already_exists"));
    assert_eq!(world.stored(ada.user).len(), 1);
}

#[test]
fn pky_13_an_existing_address_gives_already_exists_and_keeps_the_link() {
    let world = World::sign_up();
    let link = world.start_sign_up(ADA, None);
    let options = options(&world, &link);
    // A user with the address comes after the start of the sign-up.
    world.ports.store.insert_user(User {
        id: pqauth_testkit::fixtures::user_id(9),
        email: Some(Email::new("Ada@Example.com")),
        email_verified_at: None,
        name: None,
    });
    let credential = Authenticator::new(1).create(&options);
    let reply = world.sign_up_verify(&link, &credential, None);
    refused(
        &world,
        &link,
        &reply,
        new_user(&options),
        (409, "already_exists"),
    );
    assert_eq!(link_challenge(&world).consumed_at, None);
    let open = challenges(&world, ChallengePurpose::PasskeySignUp);
    assert!(open.iter().all(|c| c.consumed_at.is_none()));
}

/// Hooks that refuse each new user (ARC-8).
struct Refuses;

impl Hooks for Refuses {
    fn user_creating<'a>(
        &'a self,
        _: &'a UserCreating,
    ) -> BoxFuture<'a, Result<HookDecision<UserCreatingChanges>, HookError>> {
        let refusal = Refusal::SignUpNotPermitted("No account for this domain.".into());
        Box::pin(async move { Ok(HookDecision::Refuse(refusal)) })
    }
}

#[test]
fn pky_13_a_hook_that_refuses_keeps_the_link_and_the_challenge() {
    let world = World::sign_up_with(|_| {}, |_| {}, |b, _| b.hooks(Refuses));
    let link = world.start_sign_up(ADA, None);
    let options = options(&world, &link);
    let credential = Authenticator::new(1).create(&options);
    let reply = world.sign_up_verify(&link, &credential, None);
    refused(
        &world,
        &link,
        &reply,
        new_user(&options),
        (403, "sign_up_not_permitted"),
    );
    assert_eq!(link_challenge(&world).consumed_at, None);
    let open = challenges(&world, ChallengePurpose::PasskeySignUp);
    assert!(open.iter().all(|c| c.consumed_at.is_none()));
}

#[test]
fn pky_13_the_closed_mode_refuses_the_sign_up_and_keeps_the_link() {
    let world = World::sign_up_with(|_| {}, |_| {}, |b, _| b.sign_up_mode(SignUpMode::Closed));
    let link = world.stored_link(1, ADA);
    let options = world.sign_up_options(&link);
    assert_eq!(options.answer.code(), (403, "sign_up_not_permitted"));
    let credential = Authenticator::new(1).create(&json!({"challenge": "AA"}));
    let reply = world.sign_up_verify(&link, &credential, None);
    assert_eq!(reply.answer.code(), (403, "sign_up_not_permitted"));
    assert_eq!(link_challenge(&world).consumed_at, None);
}

/// A world with the organizations feature in the mode `mode`, and an invitation to `ADA`.
fn team(mode: SignUpMode) -> (World, Invited) {
    let world = World::sign_up_with(
        |_| {},
        |_| {},
        |builder, store| {
            let organizations =
                OrganizationsFeature::new(OrganizationsConfig::default(), store.clone());
            builder.sign_up_mode(mode).feature(organizations)
        },
    );
    let invited = Invited::new(&world.ports.store, 101, ADA, world.now()).unwrap();
    (world, invited)
}

#[test]
fn pky_13_org_3_the_invitation_is_accepted_before_the_sign_in() {
    for mode in [SignUpMode::Open, SignUpMode::InvitationOnly] {
        let (world, invited) = team(mode);
        let link = world.start_invited_sign_up(ADA, None, Some(&invited.token));
        let (reply, user) = passkey_sign_up(&world, &link, &Authenticator::new(1));
        assert_eq!(reply.answer.status, 200, "{mode:?} {:?}", reply.answer.body);
        let body = &reply.answer.body;
        assert_eq!(body["organization_id"], invited.organization.to_string());
        assert_eq!(body["status"], "complete");
        assert_eq!(invited.roles(user), ["member"], "{mode:?}");
    }
}

#[test]
fn pky_13_the_invitation_only_mode_refuses_a_link_whose_invitation_stopped() {
    let (world, invited) = team(SignUpMode::InvitationOnly);
    // An invitation that stops after the options keeps the link valid (ORG-3).
    let link = world.start_invited_sign_up(ADA, None, Some(&invited.token));
    let options = self::options(&world, &link);
    invited.cancel();
    let credential = Authenticator::new(1).create(&options);
    let reply = world.sign_up_verify(&link, &credential, None);
    assert_eq!(reply.answer.code(), (403, "sign_up_not_permitted"));
    assert_eq!(find_user(&world, new_user(&options)), None);
    let open = challenges(&world, ChallengePurpose::EmailVerification);
    assert!(
        open.iter()
            .any(|c| c.consumed_at.is_none() && c.expires_at > world.now())
    );
}

#[test]
fn pky_13_the_deletion_of_this_passkey_gives_last_sign_in_method() {
    let world = World::sign_up();
    let link = world.start_sign_up(ADA, None);
    let (reply, user) = passkey_sign_up(&world, &link, &Authenticator::new(1));
    let client = Client {
        user,
        session: SessionId::new(world.now(), [0; 10]).unwrap(),
        secret: reply.cookie(SESSION).unwrap(),
    };
    let id = world.stored(user)[0].id.to_string();
    let answer = client.send(
        &world,
        Method::DELETE,
        &format!("/v1/passkeys/{id}"),
        &json!({}),
    );
    assert_eq!(
        answer.code(),
        (409, "last_sign_in_method"),
        "{:?}",
        answer.body
    );
    assert_eq!(world.stored(user).len(), 1);
}

/// Calls each deletion of the new passkeys of the kernel, as a deny does (PKY-11).
fn revoke(world: &World, user: UserId, since: Timestamp) -> Vec<SessionId> {
    let cx = now_or_never(Cx::resolve(&world.auth, Caller::default()))
        .unwrap()
        .unwrap();
    let mut sessions = Vec::new();
    for revocation in world.auth.contracts().passkey_revocations() {
        let revoked = revocation.delete_added_since(&cx, user, since, world.now());
        let revoked = now_or_never(revoked).unwrap().unwrap();
        sessions.extend(revoked.into_result().unwrap());
    }
    sessions
}

#[test]
fn pky_13_pky_11_a_deny_after_the_sign_up_keeps_the_passkey_of_the_sign_up() {
    let world = World::sign_up();
    let start = world.now();
    let link = world.start_sign_up(ADA, None);
    let (reply, user) = passkey_sign_up(&world, &link, &Authenticator::new(1));
    assert_eq!(reply.answer.status, 200, "{:?}", reply.answer.body);
    world.advance(60);
    // A deny of a later sign-in deletes the sessions, but not the passkey: it is older.
    assert_eq!(revoke(&world, user, world.now()).len(), 1);
    assert_eq!(world.stored(user).len(), 1);
    assert_eq!(world.ports.store.session_count(user), 0);
    // The passkey has the time of the sign-up. A deny of a sign-in that started before it
    // deletes it, also as the last sign-in method.
    revoke(&world, user, start);
    assert_eq!(world.stored(user), []);
}

#[test]
fn pky_13_the_gates_of_the_sign_in_apply() {
    let world = World::sign_up_with(|_| {}, |_| {}, |b, _| b.feature(AskTotp));
    // A passkey with user verification is also a second factor (PKY-10). This one has none.
    let mut authenticator = Authenticator::new(1);
    authenticator.flags = UP;
    let link = world.start_sign_up(ADA, None);
    let (reply, user) = passkey_sign_up(&world, &link, &authenticator);
    assert_eq!(reply.answer.status, 200, "{:?}", reply.answer.body);
    assert_eq!(reply.answer.body["status"], "challenge_required");
    assert_eq!(reply.answer.body["user"]["id"], user.to_string());
    assert!(reply.answer.body["challenge"].is_object());
    assert!(reply.cookie(SESSION).is_none());
    assert_eq!(world.stored(user).len(), 1);
}

#[test]
fn pky_14_the_sign_up_does_not_offer_or_accept_a_classical_passkey() {
    let verifier = Arc::new(pqauth_testkit::FakeForeignVerifier::new());
    let world = World::sign_up_with(
        move |config| config.classical_verifier = Some(verifier),
        |_| {},
        |builder, _| builder,
    );
    let link = world.start_sign_up(ADA, Some("Ada"));
    let options = options(&world, &link);
    let params = options["pubKeyCredParams"].as_array().unwrap();
    let algorithms: Vec<i64> = params.iter().map(|p| p["alg"].as_i64().unwrap()).collect();
    assert_eq!(algorithms, [-49, -50, -48]);
    for authenticator in [Authenticator::es256(1), Authenticator::ed25519(2)] {
        let (reply, user) = passkey_sign_up(&world, &link, &authenticator);
        refused(&world, &link, &reply, user, (422, "validation_failed"));
    }
}

/// Gives the roles of a user in the organization of the invitation.
type ReadRoles = Box<dyn Fn(UserId) -> Vec<String> + Send>;

/// A fake gate that reads the roles of the user during the sign-in, and permits it (ORG-3).
#[derive(Clone, Default)]
struct RolesAtSignIn {
    read: Arc<Mutex<Option<ReadRoles>>>,
    seen: Arc<Mutex<Vec<Vec<String>>>>,
}

impl pqauth_core::contracts::SignInGate for RolesAtSignIn {
    fn check<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        attempt: &'a pqauth_core::contracts::Authenticated,
    ) -> BoxFuture<'a, Result<pqauth_core::contracts::GateDecision, pqauth_core::AuthError>> {
        let read = self.read.lock().unwrap();
        let roles = read
            .as_ref()
            .map_or_else(Vec::new, |read| read(attempt.user_id));
        self.seen.lock().unwrap().push(roles);
        Box::pin(async { Ok(pqauth_core::contracts::GateDecision::Permit) })
    }
}

impl pqauth_core::feature::Feature for RolesAtSignIn {
    fn id(&self) -> pqauth_core::feature::FeatureId {
        pqauth_core::feature::FeatureId::TwoFactor
    }

    fn routes(&self) -> &'static [pqauth_core::route::Route] {
        &[]
    }

    fn contracts(&self, reg: &mut pqauth_core::contracts::Contracts) {
        reg.sign_in_gate(Arc::new(self.clone()));
    }

    fn call<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _op: pqauth_core::operation::OperationId,
        _input: pqauth_core::feature::RawInput<'a>,
    ) -> BoxFuture<'a, Result<pqauth_core::feature::RawReply, pqauth_core::AuthError>> {
        Box::pin(async {
            Err(pqauth_core::AuthError::new(
                pqauth_core::ErrorCode::NotFound,
            ))
        })
    }
}

#[test]
fn pky_13_org_3_the_sign_in_gate_sees_the_membership_of_the_invitation() {
    let gate = RolesAtSignIn::default();
    let world = World::sign_up_with(
        |_| {},
        |_| {},
        |builder, store| {
            let organizations =
                OrganizationsFeature::new(OrganizationsConfig::default(), store.clone());
            builder.feature(organizations).feature(gate.clone())
        },
    );
    let invited = Invited::new(&world.ports.store, 101, ADA, world.now()).unwrap();
    let reader = invited.clone();
    *gate.read.lock().unwrap() = Some(Box::new(move |user| reader.roles(user)));
    let link = world.start_invited_sign_up(ADA, None, Some(&invited.token));
    let (reply, user) = passkey_sign_up(&world, &link, &Authenticator::new(1));
    assert_eq!(reply.answer.status, 200, "{:?}", reply.answer.body);
    assert_eq!(reply.answer.body["status"], "complete");
    // ORG-3: the acceptance comes before the sign-in. Thus the gate sees the membership.
    assert_eq!(*gate.seen.lock().unwrap(), [vec!["member".to_owned()]]);
    assert_eq!(invited.roles(user), ["member"]);
}

/// A step that a test runs one time.
type Step = Box<dyn FnOnce() + Send>;

/// A fake breach checker that runs a step one time and finds no password (CRD-7). The password
/// path calls it after it read the open link and before it claims the link.
#[derive(Clone, Default)]
struct StepInBreachCheck(Arc<Mutex<Option<Step>>>);

impl pqauth_core::breach::BreachChecker for StepInBreachCheck {
    fn is_breached<'a>(
        &'a self,
        _password: &'a pqauth_types::Secret<String>,
    ) -> BoxFuture<'a, Result<bool, pqauth_core::breach::BreachCheckError>> {
        let step = self.0.lock().unwrap().take();
        if let Some(step) = step {
            step();
        }
        Box::pin(async { Ok(false) })
    }
}

#[test]
fn pky_13_a_passkey_that_uses_the_link_read_by_a_password_request_gives_one_user() {
    let checker = StepInBreachCheck::default();
    let world = Arc::new(World::sign_up_with(
        |_| {},
        |_| {},
        |builder, _| builder.breach_checker(checker.clone()),
    ));
    let link = world.start_sign_up(ADA, None);
    let options = options(&world, &link);
    let result = Arc::new(Mutex::new(None));
    let step = {
        let (world, link, result) = (Arc::clone(&world), link.clone(), Arc::clone(&result));
        let credential = Authenticator::new(1).create(&options);
        move || {
            let reply = world.sign_up_verify(&link, &credential, None);
            *result.lock().unwrap() = Some(reply.answer.status);
        }
    };
    // The passkey request runs after the password request read the open link.
    *checker.0.lock().unwrap() = Some(Box::new(step));
    let body = json!({"token": link.token, "password": GOOD});
    let by_password = world.link_request(&link, "/v1/email/verify", &body);
    assert_eq!(*result.lock().unwrap(), Some(200));
    assert_eq!(
        by_password.answer.code(),
        (410, "challenge_consumed"),
        "{:?}",
        by_password.answer.body
    );
    assert!(by_password.cookie(SESSION).is_none());
    // The passkey made the only user. The user has a passkey and no password.
    let user = new_user(&options);
    assert!(find_user(&world, user).is_some());
    assert_eq!(world.stored(user).len(), 1);
    let password = now_or_never(world.ports.store.find_password(user)).unwrap();
    assert_eq!(password, Ok(None));
    let body = json!({"email": ADA, "password": GOOD});
    let signed_in = world.anonymous("/v1/sign-in/password", &body, None);
    assert_ne!(signed_in.answer.status, 200, "{:?}", signed_in.answer.body);
}
