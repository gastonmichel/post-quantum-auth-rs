//! The classical passkey as a second factor (PKY-14): the registration, the second factor, the
//! step-up and the strength in the session. The fake of the testkit verifies the signatures.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::sync::Arc;

use http::Method;
use pqauth_core::Caller;
use pqauth_core::contracts::Authenticated;
use pqauth_core::session::{AuthMethod, SessionStore as _, Strength};
use pqauth_core::sign_in::{SignInOutcome, complete_sign_in};
use pqauth_testkit::{FAKE_BAD_KEY_BYTE, FakeForeignVerifier, now_or_never};
use pqauth_types::{ChallengeId, SessionId, UserId};
use serde_json::{Value, json};
use world::authenticator::{UP, UP_UV_BE};
use world::{Answer, Authenticator, Client, World, user_handle};

const INVALID_CREDENTIALS: (u16, &str) = (401, "invalid_credentials");

/// A world with the fake two-factor feature and the fake foreign verifier.
fn classical_world() -> (World, FakeForeignVerifier) {
    let fake = FakeForeignVerifier::new();
    let verifier = fake.clone();
    let world = World::with_passkey_factor_and(move |config| {
        config.classical_verifier = Some(Arc::new(verifier));
    });
    (world, fake)
}

/// Gives the COSE identifiers of the algorithms of the creation options.
fn offered(options: &Answer) -> Vec<i64> {
    let params = options.body["pubKeyCredParams"].as_array().unwrap();
    params.iter().map(|p| p["alg"].as_i64().unwrap()).collect()
}

/// A pending sign-in after an email link: its challenge and its binding secret.
struct Pending {
    id: ChallengeId,
    binding: String,
}

/// Signs `user` in with an email link through the kernel. The gate asks for a passkey.
fn pending(world: &World, user: UserId) -> Pending {
    let cx = pqauth_core::Cx::new(&world.auth, Caller::default());
    let attempt = Authenticated::new(user).method(AuthMethod::EmailLink, Strength::Symmetric);
    match now_or_never(complete_sign_in(&cx, attempt))
        .unwrap()
        .unwrap()
    {
        SignInOutcome::ChallengeRequired {
            challenge, binding, ..
        } => Pending {
            id: challenge,
            binding: binding.expose_secret().to_owned(),
        },
        other => panic!("{other:?}"),
    }
}

impl Pending {
    fn cookie(&self) -> String {
        format!("__Host-pqauth.challenge={}", self.binding)
    }

    fn options(&self, world: &World) -> Answer {
        let path = format!("/v1/challenges/{}/passkey-options", self.id);
        world
            .anonymous(&path, &json!({}), Some(&self.cookie()))
            .answer
    }

    fn verify(&self, world: &World, credential: &Value) -> Answer {
        let path = format!("/v1/challenges/{}/verify", self.id);
        let body = json!({"method": "passkey", "credential": credential});
        world.anonymous(&path, &body, Some(&self.cookie())).answer
    }
}

fn step_up_options(world: &World, client: &Client) -> Answer {
    let path = "/v1/reauthenticate/passkey/options";
    client.send(world, Method::POST, path, &json!({}))
}

fn step_up(world: &World, client: &Client, credential: &Value) -> Answer {
    let body = json!({"method": "passkey", "credential": credential});
    client.send(world, Method::POST, "/v1/reauthenticate", &body)
}

/// Gives the session of the answer `answer`, as the store has it.
fn session_of(world: &World, answer: &Answer) -> pqauth_core::session::Session {
    let id: SessionId = answer.body["session"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let found = now_or_never(world.ports.store.find_session_by_id(id, world.now()));
    found.unwrap().unwrap().expect("the session").0
}

/// Gives the credential identifiers of the options `options`.
fn allowed(options: &Answer) -> Vec<String> {
    let list = options.body["allowCredentials"].as_array().unwrap();
    list.iter()
        .map(|c| c["id"].as_str().unwrap().to_owned())
        .collect()
}

fn credential_id(authenticator: &Authenticator) -> String {
    pqauth_codec::base64url::encode(&authenticator.credential_id)
}

// The registration.

#[test]
fn pky_14_the_registration_options_offer_ed25519_and_es256_after_ml_dsa() {
    let (world, _) = classical_world();
    let ada = world.client(1);
    assert_eq!(offered(&ada.options(&world)), [-49, -50, -48, -8, -7]);
    // Without the verifier, the options stay as PKY-9 gives them.
    let world = World::with_passkey_factor();
    let ada = world.client(1);
    assert_eq!(offered(&ada.options(&world)), [-49, -50, -48]);
}

#[test]
fn pky_14_a_classical_passkey_registers_with_the_strength_classical() {
    for (authenticator, alg) in [
        (Authenticator::es256(1), -7),
        (Authenticator::ed25519(2), -8),
    ] {
        let (world, _) = classical_world();
        let ada = world.client(1);
        let output = ada.register(&world, &authenticator);
        assert_eq!(output["algorithm"], alg);
        assert_eq!(output["strength"], "classical");
        let list = ada.list(&world);
        assert_eq!(list.body["passkeys"][0]["strength"], "classical");
        assert_eq!(world.stored(ada.user)[0].algorithm, alg);
    }
}

#[test]
fn pky_14_without_the_verifier_a_classical_passkey_is_refused() {
    let world = World::with_passkey_factor();
    let ada = world.client(1);
    let options = ada.options(&world);
    let answer = ada.verify(&world, &Authenticator::es256(1).create(&options.body), None);
    assert_eq!(answer.code(), (422, "validation_failed"));
    assert_eq!(world.stored(ada.user), []);
}

#[test]
fn pky_14_a_key_that_the_verifier_refuses_is_refused() {
    let (world, _) = classical_world();
    let ada = world.client(1);
    for mut authenticator in [Authenticator::es256(1), Authenticator::ed25519(1)] {
        let mut key = authenticator.cose_key();
        // The first byte of the x coordinate.
        key[10] = FAKE_BAD_KEY_BYTE;
        authenticator.other_key = Some(key);
        let options = ada.options(&world);
        let answer = ada.verify(&world, &authenticator.create(&options.body), None);
        assert_eq!(
            answer.code(),
            (422, "validation_failed"),
            "{:?}",
            answer.body
        );
    }
    assert_eq!(world.stored(ada.user), []);
}

// The second factor.

#[test]
fn pky_14_the_factor_options_contain_the_classical_and_the_ml_dsa_passkeys() {
    let (world, _) = classical_world();
    let ada = world.client(1);
    let ml_dsa = Authenticator::new(1);
    let es256 = Authenticator::es256(2);
    let ed25519 = Authenticator::ed25519(3);
    for authenticator in [&ml_dsa, &es256, &ed25519] {
        ada.register(&world, authenticator);
    }
    let options = pending(&world, ada.user).options(&world);
    assert_eq!(options.status, 200, "{:?}", options.body);
    let mut ids = allowed(&options);
    ids.sort();
    let mut expected: Vec<String> = [&ml_dsa, &es256, &ed25519]
        .into_iter()
        .map(credential_id)
        .collect();
    expected.sort();
    assert_eq!(ids, expected);
    let options = step_up_options(&world, &ada);
    assert_eq!(allowed(&options).len(), 3);
}

#[test]
fn pky_14_a_classical_second_factor_completes_the_sign_in_with_the_strength_classical() {
    for authenticator in [Authenticator::es256(1), Authenticator::ed25519(1)] {
        let (world, fake) = classical_world();
        let ada = world.client(1);
        ada.register(&world, &authenticator);
        let flow = pending(&world, ada.user);
        let options = flow.options(&world);
        let credential = authenticator.get(&options.body, Some(&user_handle(ada.user)));
        let answer = flow.verify(&world, &credential);
        assert_eq!(answer.status, 200, "{:?}", answer.body);
        assert_eq!(answer.body["status"], "complete");
        assert_eq!(fake.verifications(), 1);
        let session = session_of(&world, &answer);
        assert!(session.classical);
        let methods = world.ports.store.session_methods(session.id);
        let passkey = methods.iter().find(|m| m.method == AuthMethod::Passkey);
        assert_eq!(passkey.unwrap().strength, Strength::Classical);
    }
}

#[test]
fn pky_14_a_wrong_classical_signature_is_refused() {
    let authenticator = Authenticator::es256(1);
    let (world, _) = classical_world();
    let ada = world.client(1);
    ada.register(&world, &authenticator);
    let flow = pending(&world, ada.user);
    let options = flow.options(&world);
    let mut credential = authenticator.get(&options.body, None);
    credential["response"]["signature"] = json!("AAAA");
    assert_eq!(flow.verify(&world, &credential).code(), INVALID_CREDENTIALS);
}

#[test]
fn pky_14_a_user_with_ml_dsa_and_classical_passkeys_can_use_each_one() {
    let (world, _) = classical_world();
    let ada = world.client(1);
    let ml_dsa = Authenticator::new(1);
    let es256 = Authenticator::es256(2);
    ada.register(&world, &ml_dsa);
    ada.register(&world, &es256);
    for (authenticator, classical) in [(&ml_dsa, false), (&es256, true)] {
        let flow = pending(&world, ada.user);
        let options = flow.options(&world);
        let credential = authenticator.get(&options.body, None);
        let answer = flow.verify(&world, &credential);
        assert_eq!(answer.status, 200, "{:?}", answer.body);
        assert_eq!(session_of(&world, &answer).classical, classical);
    }
}

// The step-up.

#[test]
fn pky_14_a_classical_step_up_ignores_the_user_verification() {
    for flags in [UP, UP_UV_BE] {
        // The session of `client` has the method password: the step-up has assurance 2.
        let mut authenticator = Authenticator::ed25519(1);
        let (world, _) = classical_world();
        let ada = world.client(1);
        ada.register(&world, &authenticator);
        authenticator.flags = flags;
        let options = step_up_options(&world, &ada);
        let credential = authenticator.get(&options.body, None);
        let answer = step_up(&world, &ada, &credential);
        assert_eq!(answer.status, 200, "{:?}", answer.body);
        assert_eq!(answer.body["session"]["assurance"], 2, "{flags}");
        let session = session_of(&world, &answer);
        assert_eq!(session.fresh_assurance, 2, "{flags}");
        assert!(session.classical);
    }
}

#[test]
fn pky_14_a_classical_step_up_of_a_passkey_session_has_assurance_1() {
    for flags in [UP, UP_UV_BE] {
        let ml_dsa = Authenticator::new(1);
        let mut es256 = Authenticator::es256(2);
        let (world, _) = classical_world();
        let ada = world.client(1);
        ada.register(&world, &ml_dsa);
        ada.register(&world, &es256);
        // A session from a passkey sign-in with user verification: only the method passkey.
        let signed_in = world.passkey_sign_in(&ml_dsa, ada.user);
        assert_eq!(signed_in.answer.body["session"]["assurance"], 2);
        let secret = signed_in.cookie("__Host-pqauth.session").unwrap();
        let session: SessionId = signed_in.answer.body["session"]["id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let client = Client {
            user: ada.user,
            session,
            secret,
        };
        es256.flags = flags;
        let options = step_up_options(&world, &client);
        let credential = es256.get(&options.body, None);
        let answer = step_up(&world, &client, &credential);
        assert_eq!(answer.status, 200, "{:?}", answer.body);
        // The session keeps its assurance 2. The step-up has assurance 1 (SES-5).
        let session = session_of(&world, &answer);
        assert_eq!(session.fresh_assurance, 1, "{flags}");
        assert!(session.classical);
    }
}

// The algorithm and the counter.

#[test]
fn pky_14_a_stored_algorithm_that_is_not_the_algorithm_of_the_key_is_refused() {
    let (world, _) = classical_world();
    let ada = world.client(1);
    let ed25519 = Authenticator::ed25519(1);
    let es256 = Authenticator::es256(2);
    let ml_dsa = Authenticator::new(3);
    ada.register(&world, &ed25519);
    ada.register(&world, &es256);
    ada.register(&world, &ml_dsa);
    // The store says ES256 for the Ed25519 key, Ed25519 for the ES256 key, and ES256 for the
    // ML-DSA key.
    for (authenticator, wrong) in [(&ed25519, -7), (&es256, -8), (&ml_dsa, -7)] {
        world
            .ports
            .store
            .set_passkey_algorithm(&authenticator.credential_id, wrong);
    }
    for authenticator in [&ed25519, &es256, &ml_dsa] {
        let flow = pending(&world, ada.user);
        let options = flow.options(&world);
        let credential = authenticator.get(&options.body, None);
        assert_eq!(flow.verify(&world, &credential).code(), INVALID_CREDENTIALS);
    }
}

#[test]
fn pky_14_the_counter_of_a_classical_passkey_follows_pky_4() {
    let mut authenticator = Authenticator::es256(1);
    authenticator.count = 5;
    let (world, _) = classical_world();
    let ada = world.client(1);
    ada.register(&world, &authenticator);
    authenticator.count = 6;
    let flow = pending(&world, ada.user);
    let options = flow.options(&world);
    let answer = flow.verify(&world, &authenticator.get(&options.body, None));
    assert_eq!(answer.status, 200, "{:?}", answer.body);
    assert_eq!(world.stored(ada.user)[0].sign_count, 6);
    // A counter that goes backward can show a clone.
    authenticator.count = 3;
    let flow = pending(&world, ada.user);
    let options = flow.options(&world);
    let answer = flow.verify(&world, &authenticator.get(&options.body, None));
    assert_eq!(answer.code(), INVALID_CREDENTIALS);
    assert_eq!(world.stored(ada.user)[0].sign_count, 6);
}

// The deletion.

/// Gives the identifiers of the stored passkeys of `user`, in the sequence of the store.
fn ids(world: &World, user: UserId) -> Vec<(i32, String)> {
    let rows = world.stored(user);
    rows.iter()
        .map(|row| (row.algorithm, row.id.to_string()))
        .collect()
}

#[test]
fn pky_14_without_the_rule_the_user_can_always_delete_a_classical_passkey() {
    let (world, _) = classical_world();
    world
        .other_method
        .store(false, core::sync::atomic::Ordering::SeqCst);
    let ada = world.client(1);
    ada.register(&world, &Authenticator::new(1));
    ada.register(&world, &Authenticator::es256(2));
    // The classical passkey is not a sign-in method. Thus the ML-DSA passkey stays.
    let (_, classical) = ids(&world, ada.user)
        .into_iter()
        .find(|(alg, _)| *alg == -7)
        .unwrap();
    // The registrations used the limit of the send class (ARC-7).
    world.advance(61);
    assert_eq!(ada.delete(&world, &classical).status, 204);
    let (_, ml_dsa) = ids(&world, ada.user).pop().unwrap();
    assert_eq!(
        ada.delete(&world, &ml_dsa).code(),
        (409, "last_sign_in_method")
    );
}

#[test]
fn pky_14_tfa_8_with_the_rule_and_the_choice_the_last_classical_passkey_stays() {
    let (world, _) = classical_world();
    let ada = world.client(1);
    ada.register(&world, &Authenticator::ed25519(1));
    world
        .factor
        .rule
        .store(true, core::sync::atomic::Ordering::SeqCst);
    let (_, id) = ids(&world, ada.user).pop().unwrap();
    assert_eq!(ada.delete(&world, &id).code(), (409, "conflict"));
    assert_eq!(world.stored(ada.user).len(), 1);
    world
        .factor
        .choice_off
        .store(true, core::sync::atomic::Ordering::SeqCst);
    assert_eq!(ada.delete(&world, &id).status, 204);
}

#[test]
fn pky_14_tfa_8_with_the_rule_and_the_choice_a_passkey_of_each_algorithm_keeps_the_factor() {
    let (world, _) = classical_world();
    let ada = world.client(1);
    ada.register(&world, &Authenticator::new(1));
    ada.register(&world, &Authenticator::es256(2));
    ada.register(&world, &Authenticator::ed25519(3));
    world
        .factor
        .rule
        .store(true, core::sync::atomic::Ordering::SeqCst);
    // The registrations used the limit of the send class (ARC-7).
    world.advance(61);
    let rows = ids(&world, ada.user);
    let of = |wanted: i32| {
        rows.iter()
            .find(|(alg, _)| *alg == wanted)
            .unwrap()
            .1
            .clone()
    };
    // The user has a password. Thus the ML-DSA passkey can go, and a classical one stays.
    assert_eq!(ada.delete(&world, &of(-49)).status, 204);
    assert_eq!(ada.delete(&world, &of(-7)).status, 204);
    assert_eq!(ada.delete(&world, &of(-8)).code(), (409, "conflict"));
    assert_eq!(world.stored(ada.user).len(), 1);
}

// The sign-in.

const SECOND_FACTOR_ONLY: (u16, &str) = (403, "second_factor_only");

/// Writes the passkey of `authenticator` for `user` directly in the store, as a registration
/// with the verifier did before the application removed it.
fn stored_classical(world: &World, user: UserId, authenticator: &Authenticator, n: u8) {
    use pqauth_passkeys::store::{PasskeyCreated, PasskeyStore as _, StoredPasskey};
    let algorithm = match authenticator.classical {
        Some(pqauth_core::ports::ForeignAlg::Es256) => -7,
        _ => -8,
    };
    let row = StoredPasskey {
        id: pqauth_types::PasskeyId::new(world.now(), [n; 10]).unwrap(),
        user_id: user,
        credential_id: authenticator.credential_id.clone(),
        public_key: authenticator.cose_key(),
        algorithm,
        sign_count: 0,
        user_verified_at_registration: true,
        backup_eligible: true,
        backed_up: false,
        aaguid: authenticator.aaguid,
        name: "Passkey".to_owned(),
        transports: std::collections::BTreeSet::new(),
        created_at: world.now(),
        last_used_at: None,
    };
    let created = now_or_never(world.ports.store.create_passkey(&row, 10)).unwrap();
    assert_eq!(created, Ok(PasskeyCreated::Created));
}

/// Gives the count of the passkey sign-in challenges that are open.
fn open_sign_ins(world: &World) -> usize {
    let challenges = world.ports.store.challenges().into_iter();
    challenges
        .filter(|c| {
            c.purpose == pqauth_core::challenge::ChallengePurpose::PasskeySignIn
                && c.consumed_at.is_none()
        })
        .count()
}

#[test]
fn pky_14_a_correct_classical_passkey_on_the_sign_in_gives_second_factor_only() {
    for authenticator in [Authenticator::es256(1), Authenticator::ed25519(2)] {
        let (world, fake) = classical_world();
        let ada = world.client(1);
        ada.register(&world, &authenticator);
        let reply = world.passkey_sign_in(&authenticator, ada.user);
        assert_eq!(
            reply.answer.code(),
            SECOND_FACTOR_ONLY,
            "{:?}",
            reply.answer.body
        );
        // The passkey is not a sign-in method: no session.
        assert!(reply.cookie("__Host-pqauth.session").is_none());
        assert_eq!(world.ports.store.session_count(ada.user), 1);
        assert_eq!(fake.verifications(), 1);
        // The answer uses the challenge.
        assert_eq!(open_sign_ins(&world), 0);
    }
}

#[test]
fn pky_14_a_wrong_classical_passkey_on_the_sign_in_gives_invalid_credentials_and_keeps_the_challenge()
 {
    let authenticator = Authenticator::es256(1);
    let (world, _) = classical_world();
    let ada = world.client(1);
    ada.register(&world, &authenticator);
    // A wrong signature.
    let options = world.sign_in_options();
    let cookie = options.cookie("__Host-pqauth.passkey");
    let mut credential = authenticator.get(&options.answer.body, Some(&user_handle(ada.user)));
    credential["response"]["signature"] = json!("AAAA");
    let reply = world.sign_in_verify(&credential, cookie.as_deref());
    assert_eq!(reply.answer.code(), INVALID_CREDENTIALS);
    // A wrong signature does not use the challenge, as for an unknown credential.
    assert_eq!(open_sign_ins(&world), 1);
    // A user handle of a different user.
    let options = world.sign_in_options();
    let cookie = options.cookie("__Host-pqauth.passkey");
    let other = user_handle(pqauth_testkit::fixtures::user_id(2));
    let credential = authenticator.get(&options.answer.body, Some(&other));
    let reply = world.sign_in_verify(&credential, cookie.as_deref());
    assert_eq!(reply.answer.code(), INVALID_CREDENTIALS);
}

#[test]
fn pky_14_without_the_verifier_a_classical_passkey_on_the_sign_in_gives_invalid_credentials() {
    let authenticator = Authenticator::es256(1);
    let world = World::with_passkey_factor();
    let ada = world.client(1);
    stored_classical(&world, ada.user, &authenticator, 1);
    let reply = world.passkey_sign_in(&authenticator, ada.user);
    assert_eq!(reply.answer.code(), INVALID_CREDENTIALS);
    // The answer is the answer of PKY-10 for a passkey that cannot sign in.
    assert_eq!(open_sign_ins(&world), 1);
}

// The verifier is removed.

/// Gives `available` and `enrolled` of the passkey verifier for `user`.
fn verifier_values(world: &World, user: UserId) -> (bool, bool) {
    use pqauth_core::contracts::FactorKind;
    let cx = pqauth_core::Cx::new(&world.auth, Caller::default());
    let verifiers = world.auth.contracts().factor_verifiers();
    let verifier = verifiers
        .iter()
        .find(|verifier| verifier.kind() == FactorKind::Passkey)
        .unwrap();
    let available = now_or_never(verifier.available(&cx, user))
        .unwrap()
        .unwrap();
    let enrolled = now_or_never(verifier.enrolled(&cx, user)).unwrap().unwrap();
    (available, enrolled)
}

#[test]
fn pky_14_without_the_verifier_a_classical_passkey_stays_but_cannot_answer() {
    let authenticator = Authenticator::ed25519(1);
    let world = World::with_passkey_factor();
    let ada = world.client(1);
    stored_classical(&world, ada.user, &authenticator, 1);
    // The passkey stays in the list with the strength classical.
    let list = ada.list(&world);
    assert_eq!(list.body["passkeys"][0]["strength"], "classical");
    // The user still has the passkey, but it cannot answer.
    assert_eq!(verifier_values(&world, ada.user), (false, true));
    assert_eq!(
        step_up_options(&world, &ada).code(),
        (403, "reauthentication_required")
    );
    let options = pending(&world, ada.user).options(&world);
    assert_eq!(options.code(), (422, "validation_failed"));
    // With the verifier, the passkey can answer.
    let (world, _) = classical_world();
    let ada = world.client(1);
    stored_classical(&world, ada.user, &authenticator, 1);
    assert_eq!(verifier_values(&world, ada.user), (true, true));
    // A user with no passkey has no passkey factor.
    let other = world.client(2);
    assert_eq!(verifier_values(&world, other.user), (false, false));
}

/// Sends `credential` two times with the same challenge. Gives the two answers, `true` after
/// each answer if the challenge stays open, and the kinds and outcomes of the new events.
fn two_answers(world: &World, credential: impl Fn(&Value) -> Value) -> Vec<String> {
    // Each call starts after the window of the credential class (ARC-7).
    world.advance(61);
    let options = world.sign_in_options();
    let cookie = options.cookie("__Host-pqauth.passkey");
    let credential = credential(&options.answer.body);
    let before = world.events.events().len();
    let open = open_sign_ins(world);
    let mut seen = Vec::new();
    for _ in 0..2 {
        let reply = world.sign_in_verify(&credential, cookie.as_deref());
        let stays = open_sign_ins(world) == open;
        seen.push(format!("{:?} {stays}", reply.answer.code()));
    }
    let events = world.events.events();
    for event in events.iter().skip(before) {
        seen.push(format!("{:?} {:?}", event.kind, event.outcome));
    }
    seen
}

#[test]
fn pky_14_a_wrong_classical_passkey_on_the_sign_in_does_not_show_that_the_credential_exists() {
    let es256 = Authenticator::es256(1);
    let ml_dsa = Authenticator::new(2);
    let (world, _) = classical_world();
    let ada = world.client(1);
    ada.register(&world, &es256);
    ada.register(&world, &ml_dsa);
    let handle = user_handle(ada.user);
    let other = user_handle(pqauth_testkit::fixtures::user_id(2));
    let unknown = two_answers(&world, |options| {
        Authenticator::new(9).get(options, Some(&handle))
    });
    assert_eq!(unknown[0], format!("{INVALID_CREDENTIALS:?} true"));
    let wrong_signature = |authenticator: &Authenticator| {
        two_answers(&world, |options| {
            let mut credential = authenticator.get(options, Some(&handle));
            credential["response"]["signature"] = json!("AAAA");
            credential
        })
    };
    assert_eq!(wrong_signature(&ml_dsa), unknown);
    assert_eq!(wrong_signature(&es256), unknown);
    // A user handle of a different user.
    let wrong_handle = two_answers(&world, |options| es256.get(options, Some(&other)));
    assert_eq!(wrong_handle, unknown);
}

#[test]
fn pky_14_a_correct_classical_signature_with_a_backward_counter_uses_the_challenge() {
    for permit in [false, true] {
        let mut authenticator = Authenticator::es256(1);
        authenticator.count = 5;
        let (world, _) = classical_world_with(permit);
        let ada = world.client(1);
        ada.register(&world, &authenticator);
        authenticator.count = 3;
        let reply = world.passkey_sign_in(&authenticator, ada.user);
        let expected = if permit {
            SECOND_FACTOR_ONLY
        } else {
            INVALID_CREDENTIALS
        };
        assert_eq!(reply.answer.code(), expected, "{permit}");
        assert_eq!(open_sign_ins(&world), 0, "{permit}");
        let events = world.passkey_events();
        let clone = |event: &pqauth_core::events::AuditEvent| {
            matches!(
                event.kind,
                pqauth_core::events::EventKind::PasskeyCloneSuspected(_)
            )
        };
        assert!(events.iter().any(clone), "{permit}");
        assert_eq!(world.ports.store.session_count(ada.user), 1, "{permit}");
    }
}

/// A world with the fake verifier and the setting `permit_backward_counter` (PKY-10).
fn classical_world_with(permit: bool) -> (World, FakeForeignVerifier) {
    let fake = FakeForeignVerifier::new();
    let verifier = fake.clone();
    let world = World::with_passkey_factor_and(move |config| {
        config.classical_verifier = Some(Arc::new(verifier));
        config.permit_backward_counter = permit;
    });
    (world, fake)
}

#[test]
fn pky_14_an_ml_dsa_key_with_a_different_stored_ml_dsa_algorithm_is_refused() {
    // The test authenticator signs only with ML-DSA-65 (CRY-2). Thus the store gives the
    // ML-DSA-65 key with the identifier of ML-DSA-44 or ML-DSA-87.
    for wrong in [-48, -50] {
        let (world, _) = classical_world();
        let ada = world.client(1);
        let authenticator = Authenticator::new(1);
        ada.register(&world, &authenticator);
        world
            .ports
            .store
            .set_passkey_algorithm(&authenticator.credential_id, wrong);
        // The sign-in.
        let reply = world.passkey_sign_in(&authenticator, ada.user);
        assert_eq!(reply.answer.code(), INVALID_CREDENTIALS, "{wrong}");
        assert_eq!(open_sign_ins(&world), 1, "{wrong}");
        // The second factor.
        let flow = pending(&world, ada.user);
        let options = flow.options(&world);
        let credential = authenticator.get(&options.body, None);
        let answer = flow.verify(&world, &credential);
        assert_eq!(answer.code(), INVALID_CREDENTIALS, "{wrong}");
    }
}

/// Gives the identifier of the stored passkey of `user` with the algorithm `algorithm`.
fn id_of(world: &World, user: UserId, algorithm: i32) -> String {
    let rows = ids(world, user);
    let found = rows.into_iter().find(|(alg, _)| *alg == algorithm);
    found.unwrap().1
}

#[test]
fn pky_14_tfa_8_without_the_verifier_the_last_ml_dsa_passkey_stays() {
    let world = World::with_passkey_factor();
    let ada = world.client(1);
    ada.register(&world, &Authenticator::new(1));
    stored_classical(&world, ada.user, &Authenticator::es256(2), 2);
    world
        .factor
        .rule
        .store(true, core::sync::atomic::Ordering::SeqCst);
    // The user has a password, but the classical passkey cannot answer.
    let ml_dsa = id_of(&world, ada.user, -49);
    assert_eq!(ada.delete(&world, &ml_dsa).code(), (409, "conflict"));
    assert_eq!(world.stored(ada.user).len(), 2);
    // The classical passkey can go while the ML-DSA passkey stays.
    let classical = id_of(&world, ada.user, -7);
    assert_eq!(ada.delete(&world, &classical).status, 204);
    assert_eq!(ids(&world, ada.user), [(-49, ml_dsa)]);
}

#[test]
fn pky_14_tfa_8_without_the_verifier_two_deletions_at_the_same_time_keep_an_ml_dsa_passkey() {
    let world = Arc::new(World::with_passkey_factor());
    let ada = world.client(1);
    ada.register(&world, &Authenticator::new(1));
    ada.register(&world, &Authenticator::new(2));
    stored_classical(&world, ada.user, &Authenticator::es256(3), 3);
    world
        .factor
        .rule
        .store(true, core::sync::atomic::Ordering::SeqCst);
    // The registrations used the limit of the send class (ARC-7).
    world.advance(61);
    let rows = ids(&world, ada.user);
    let ml_dsa: Vec<String> = rows
        .iter()
        .filter(|(alg, _)| *alg == -49)
        .map(|(_, id)| id.clone())
        .collect();
    // The second deletion comes after the reads of the first one, and before its statement.
    let second = Arc::new(std::sync::Mutex::new(None));
    let step = {
        let (world, second, ada, id) = (
            Arc::clone(&world),
            Arc::clone(&second),
            ada.clone(),
            ml_dsa[1].clone(),
        );
        move || *second.lock().unwrap() = Some(ada.delete(&world, &id).status)
    };
    world.hooks.before_conditional_delete(step);
    assert_eq!(ada.delete(&world, &ml_dsa[0]).code(), (409, "conflict"));
    assert_eq!(*second.lock().unwrap(), Some(204));
    let kept: Vec<i32> = ids(&world, ada.user).iter().map(|(alg, _)| *alg).collect();
    assert_eq!(kept.iter().filter(|alg| **alg == -49).count(), 1);
}

#[test]
fn pky_14_tfa_8_the_last_sign_in_method_gives_last_sign_in_method_under_the_rule() {
    // With the verifier: one ML-DSA passkey and one classical passkey.
    let (world, _) = classical_world();
    world
        .other_method
        .store(false, core::sync::atomic::Ordering::SeqCst);
    let ada = world.client(1);
    ada.register(&world, &Authenticator::new(1));
    ada.register(&world, &Authenticator::es256(2));
    world
        .factor
        .rule
        .store(true, core::sync::atomic::Ordering::SeqCst);
    let ml_dsa = id_of(&world, ada.user, -49);
    assert_eq!(
        ada.delete(&world, &ml_dsa).code(),
        (409, "last_sign_in_method")
    );
    assert_eq!(world.stored(ada.user).len(), 2);
    // The passkey is the last factor and the last sign-in method.
    let world = World::with_passkey_factor();
    world
        .other_method
        .store(false, core::sync::atomic::Ordering::SeqCst);
    let ada = world.client(1);
    ada.register(&world, &Authenticator::new(1));
    world
        .factor
        .rule
        .store(true, core::sync::atomic::Ordering::SeqCst);
    let ml_dsa = id_of(&world, ada.user, -49);
    assert_eq!(
        ada.delete(&world, &ml_dsa).code(),
        (409, "last_sign_in_method")
    );
    assert_eq!(world.stored(ada.user).len(), 1);
}
