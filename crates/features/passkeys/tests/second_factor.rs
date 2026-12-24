//! The passkey as a second factor and for a step-up (PKY-12): the two options routes, the
//! verifier, and the attacks on the binding of the challenge.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::sync::atomic::Ordering;

use http::Method;
use pqauth_core::Caller;
use pqauth_core::challenge::ChallengeStore as _;
use pqauth_core::contracts::Authenticated;
use pqauth_core::session::{AuthMethod, Strength};
use pqauth_core::sign_in::{SignInOutcome, complete_sign_in};
use pqauth_testkit::now_or_never;
use pqauth_types::{ChallengeId, UserId};
use serde_json::{Value, json};
use world::authenticator::UP;
use world::{Answer, Authenticator, Client, World, user_handle};

const INVALID_CREDENTIALS: (u16, &str) = (401, "invalid_credentials");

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

    /// Asks for the options of the passkey (PKY-12).
    fn options(&self, world: &World) -> Answer {
        let path = format!("/v1/challenges/{}/passkey-options", self.id);
        world
            .anonymous(&path, &json!({}), Some(&self.cookie()))
            .answer
    }

    /// Sends the assertion `credential` as the answer to the challenge.
    fn verify(&self, world: &World, credential: &Value) -> Answer {
        let path = format!("/v1/challenges/{}/verify", self.id);
        let body = json!({"method": "passkey", "credential": credential});
        world.anonymous(&path, &body, Some(&self.cookie())).answer
    }
}

/// A world with the fake two-factor feature where the user 1 has the passkey of
/// `authenticator`. Gives the client of the user.
fn registered(authenticator: &Authenticator) -> (World, Client) {
    let world = World::with_passkey_factor();
    let ada = world.client(1);
    ada.register(&world, authenticator);
    (world, ada)
}

fn options_ok(answer: &Answer) -> &Value {
    assert_eq!(answer.status, 200, "{:?}", answer.body);
    &answer.body
}

#[test]
fn pky_12_the_options_of_a_pending_sign_in_list_the_passkeys_of_the_user() {
    let authenticator = Authenticator::new(1);
    let (world, ada) = registered(&authenticator);
    let options = pending(&world, ada.user).options(&world);
    let body = options_ok(&options);
    let allowed = body["allowCredentials"].as_array().unwrap();
    assert_eq!(allowed.len(), 1);
    assert_eq!(allowed[0]["type"], "public-key");
    assert_eq!(
        allowed[0]["id"],
        pqauth_codec::base64url::encode(&authenticator.credential_id)
    );
    assert_eq!(body["rpId"], "app.example");
}

#[test]
fn pky_12_api_7_the_options_need_the_binding_of_the_challenge() {
    let authenticator = Authenticator::new(1);
    let (world, ada) = registered(&authenticator);
    let flow = pending(&world, ada.user);
    let path = format!("/v1/challenges/{}/passkey-options", flow.id);
    let answer = world.anonymous(&path, &json!({}), None).answer;
    assert_eq!(answer.code(), (404, "not_found"));
}

#[test]
fn pky_12_a_passkey_answer_completes_the_sign_in_with_assurance_2() {
    for flags in [UP, world::authenticator::UP_UV_BE] {
        let mut authenticator = Authenticator::new(1);
        let (world, ada) = registered(&authenticator);
        authenticator.flags = flags;
        let flow = pending(&world, ada.user);
        let options = flow.options(&world);
        let credential = authenticator.get(options_ok(&options), Some(&user_handle(ada.user)));
        let answer = flow.verify(&world, &credential);
        assert_eq!(answer.status, 200, "{:?}", answer.body);
        assert_eq!(answer.body["status"], "complete", "{:?}", answer.body);
        assert_eq!(world.ports.store.session_count(ada.user), 2);
    }
}

#[test]
fn pky_12_a_missing_user_handle_is_permitted_and_a_different_one_is_refused() {
    let authenticator = Authenticator::new(1);
    let (world, ada) = registered(&authenticator);
    let flow = pending(&world, ada.user);
    let options = flow.options(&world);
    let other = user_handle(pqauth_testkit::fixtures::user_id(2));
    let credential = authenticator.get(options_ok(&options), Some(&other));
    assert_eq!(flow.verify(&world, &credential).code(), INVALID_CREDENTIALS);
    let credential = authenticator.get(options_ok(&options), None);
    assert_eq!(flow.verify(&world, &credential).status, 200);
}

#[test]
fn pky_12_the_answer_of_one_pending_sign_in_does_not_complete_a_different_one() {
    let authenticator = Authenticator::new(1);
    let (world, ada) = registered(&authenticator);
    let first = pending(&world, ada.user);
    let second = pending(&world, ada.user);
    let options = first.options(&world);
    let credential = authenticator.get(options_ok(&options), None);
    assert_eq!(
        second.verify(&world, &credential).code(),
        INVALID_CREDENTIALS
    );
    assert_eq!(world.ports.store.session_count(ada.user), 1);
}

#[test]
fn pky_12_a_sign_in_challenge_is_not_a_second_factor_challenge_and_the_opposite() {
    let authenticator = Authenticator::new(1);
    let (world, ada) = registered(&authenticator);
    let handle = user_handle(ada.user);
    let flow = pending(&world, ada.user);
    // A challenge of a passkey sign-in is not the answer of a pending sign-in.
    let sign_in = world.sign_in_options();
    let credential = authenticator.get(&sign_in.answer.body, Some(&handle));
    assert_eq!(flow.verify(&world, &credential).code(), INVALID_CREDENTIALS);
    // A challenge of a pending sign-in does not sign in.
    let options = flow.options(&world);
    let credential = authenticator.get(options_ok(&options), Some(&handle));
    let answer = world.native(
        "/v1/sign-in/passkey/verify",
        &json!({"credential": credential}),
    );
    assert_eq!(answer.answer.code(), (401, "invalid_token"));
    // A challenge of a registration is not the answer of a pending sign-in.
    let registration = ada.options(&world);
    let credential = authenticator.get(&registration.body, Some(&handle));
    assert_eq!(flow.verify(&world, &credential).code(), INVALID_CREDENTIALS);
    assert_eq!(world.ports.store.session_count(ada.user), 1);
}

#[test]
fn pky_12_the_passkey_of_a_different_user_is_refused() {
    let authenticator = Authenticator::new(1);
    let (world, ada) = registered(&authenticator);
    let bob = world.client(2);
    let other = Authenticator::new(2);
    bob.register(&world, &other);
    let flow = pending(&world, ada.user);
    let options = flow.options(&world);
    let credential = other.get(options_ok(&options), Some(&user_handle(bob.user)));
    assert_eq!(flow.verify(&world, &credential).code(), INVALID_CREDENTIALS);
    let credential = other.get(options_ok(&options), None);
    assert_eq!(flow.verify(&world, &credential).code(), INVALID_CREDENTIALS);
}

#[test]
fn pky_12_a_replay_of_the_answer_is_refused() {
    let authenticator = Authenticator::new(1);
    let (world, ada) = registered(&authenticator);
    let flow = pending(&world, ada.user);
    let options = flow.options(&world);
    let credential = authenticator.get(options_ok(&options), None);
    assert_eq!(flow.verify(&world, &credential).status, 200);
    assert_eq!(
        flow.verify(&world, &credential).code(),
        (410, "challenge_consumed")
    );
    // The challenge of the options is single-use: a new pending sign-in does not accept it.
    let next = pending(&world, ada.user);
    assert_eq!(next.verify(&world, &credential).code(), INVALID_CREDENTIALS);
    assert_eq!(world.ports.store.session_count(ada.user), 2);
}

#[test]
fn pky_12_a_new_request_for_the_options_ends_the_earlier_challenge() {
    let authenticator = Authenticator::new(1);
    let (world, ada) = registered(&authenticator);
    let flow = pending(&world, ada.user);
    let first = flow.options(&world);
    let second = flow.options(&world);
    assert_ne!(first.body["challenge"], second.body["challenge"]);
    let credential = authenticator.get(options_ok(&first), None);
    assert_eq!(flow.verify(&world, &credential).code(), INVALID_CREDENTIALS);
    let credential = authenticator.get(options_ok(&second), None);
    assert_eq!(flow.verify(&world, &credential).status, 200);
}

#[test]
fn pky_12_ses_11_an_answer_after_a_deny_is_refused() {
    let authenticator = Authenticator::new(1);
    let (world, ada) = registered(&authenticator);
    let flow = pending(&world, ada.user);
    let options = flow.options(&world);
    let credential = authenticator.get(options_ok(&options), None);
    // A deny, a password change, a password reset and a deletion of the user deny the sign-ins.
    now_or_never(world.ports.store.deny_sign_ins(ada.user, world.now()))
        .unwrap()
        .unwrap();
    assert_eq!(
        flow.verify(&world, &credential).code(),
        (410, "challenge_consumed")
    );
    let open = world.ports.store.challenges().into_iter().filter(|c| {
        c.purpose == pqauth_core::challenge::ChallengePurpose::PasskeySecondFactor
            && c.consumed_at.is_none()
    });
    assert_eq!(open.count(), 0);
}

#[test]
fn pky_12_a_user_with_no_passkey_gets_no_options() {
    let world = World::with_passkey_factor();
    let ada = world.client(1);
    let answer = pending(&world, ada.user).options(&world);
    assert_eq!(answer.code(), (422, "validation_failed"));
}

/// Asks for the options of a passkey step-up with the session of `client` (PKY-12).
fn step_up_options(world: &World, client: &Client) -> Answer {
    let path = "/v1/reauthenticate/passkey/options";
    client.send(world, Method::POST, path, &json!({}))
}

/// Sends the assertion `credential` as a step-up of the session of `client` (SES-5).
fn step_up(world: &World, client: &Client, credential: &Value) -> Answer {
    let body = json!({"method": "passkey", "credential": credential});
    client.send(world, Method::POST, "/v1/reauthenticate", &body)
}

#[test]
fn pky_12_ses_5_a_passkey_step_up_uses_a_challenge_of_the_session() {
    let authenticator = Authenticator::new(1);
    let (world, ada) = registered(&authenticator);
    let options = step_up_options(&world, &ada);
    let credential = authenticator.get(options_ok(&options), None);
    let answer = step_up(&world, &ada, &credential);
    assert_eq!(answer.status, 200, "{:?}", answer.body);
    // The step-up claimed the challenge. Thus a replay does not operate.
    let open = world.ports.store.challenges().into_iter().filter(|c| {
        c.purpose == pqauth_core::challenge::ChallengePurpose::PasskeyStepUp
            && c.consumed_at.is_none()
    });
    assert_eq!(open.count(), 0);
    let other = world.session(ada.user, 9);
    assert_eq!(
        step_up(&world, &other, &credential).code(),
        INVALID_CREDENTIALS
    );
}

#[test]
fn pky_12_ses_5_the_step_up_answer_of_one_session_does_not_operate_in_a_different_one() {
    let authenticator = Authenticator::new(1);
    let (world, ada) = registered(&authenticator);
    let other = world.session(ada.user, 9);
    let options = step_up_options(&world, &ada);
    let credential = authenticator.get(options_ok(&options), None);
    assert_eq!(
        step_up(&world, &other, &credential).code(),
        INVALID_CREDENTIALS
    );
    // A challenge of a pending sign-in is not a step-up challenge.
    let flow = pending(&world, ada.user);
    let options = flow.options(&world);
    let credential = authenticator.get(options_ok(&options), None);
    assert_eq!(
        step_up(&world, &ada, &credential).code(),
        INVALID_CREDENTIALS
    );
}

#[test]
fn pky_12_ses_5_a_user_with_no_passkey_gets_no_step_up_options() {
    let world = World::with_passkey_factor();
    let ada = world.client(1);
    let answer = step_up_options(&world, &ada);
    assert_eq!(answer.code(), (403, "reauthentication_required"));
}

#[test]
fn pky_12_tfa_8_the_last_passkey_stays_while_the_choice_is_on() {
    let authenticator = Authenticator::new(1);
    let (world, ada) = registered(&authenticator);
    let id = world.stored(ada.user)[0].id.to_string();
    world.factor.rule.store(true, Ordering::SeqCst);
    // The fake gives each user a second factor, also TOTP. The choice keeps the passkey.
    assert_eq!(ada.delete(&world, &id).code(), (409, "conflict"));
    assert_eq!(world.stored(ada.user).len(), 1);
    // With the choice off, the user can delete the passkey.
    world.factor.choice_off.store(true, Ordering::SeqCst);
    assert_eq!(ada.delete(&world, &id).status, 204);
}

#[test]
fn pky_12_tfa_8_while_the_choice_is_on_one_of_two_passkeys_stays() {
    let first = Authenticator::new(1);
    let (world, ada) = registered(&first);
    ada.register(&world, &Authenticator::new(2));
    let ids: Vec<String> = world
        .stored(ada.user)
        .iter()
        .map(|row| row.id.to_string())
        .collect();
    assert_eq!(ids.len(), 2);
    world.factor.rule.store(true, Ordering::SeqCst);
    // The registrations used the limit of the send class (ARC-7).
    world.advance(61);
    assert_eq!(ada.delete(&world, &ids[0]).status, 204);
    assert_eq!(ada.delete(&world, &ids[1]).code(), (409, "conflict"));
    // A passkey that the user does not have stays `not_found`.
    assert_eq!(ada.delete(&world, &ids[0]).code(), (404, "not_found"));
    assert_eq!(world.stored(ada.user).len(), 1);
}

#[test]
fn pky_12_tfa_8_without_the_rule_the_choice_does_not_keep_the_last_passkey() {
    let authenticator = Authenticator::new(1);
    let (world, ada) = registered(&authenticator);
    let id = world.stored(ada.user)[0].id.to_string();
    world.factor.choice_off.store(false, Ordering::SeqCst);
    assert_eq!(ada.delete(&world, &id).status, 204);
    assert_eq!(world.stored(ada.user).len(), 0);
}

#[test]
fn pky_12_tfa_8_without_the_rule_the_last_passkey_can_go() {
    let authenticator = Authenticator::new(1);
    let (world, ada) = registered(&authenticator);
    let id = world.stored(ada.user)[0].id.to_string();
    assert_eq!(ada.delete(&world, &id).status, 204);
}

/// Gives `credential` with a signature that is not correct.
fn with_wrong_signature(credential: &Value) -> Value {
    let mut credential = credential.clone();
    credential["response"]["signature"] = json!(pqauth_codec::base64url::encode(&[0; 3309]));
    credential
}

#[test]
fn pky_12_tfa_7_the_sixth_answer_to_a_step_up_challenge_is_refused() {
    let authenticator = Authenticator::new(1);
    let (world, ada) = registered(&authenticator);
    world.advance(61);
    let options = step_up_options(&world, &ada);
    let credential = authenticator.get(options_ok(&options), None);
    for _ in 0..5 {
        let wrong = step_up(&world, &ada, &with_wrong_signature(&credential));
        assert_eq!(wrong.code(), INVALID_CREDENTIALS);
        // The limit of the address (ARC-7) is not the subject of this test.
        world.advance(13);
    }
    // The limit of the challenge gives the same error as a wrong answer, and the correct answer
    // does not operate.
    assert_eq!(
        step_up(&world, &ada, &credential).code(),
        INVALID_CREDENTIALS
    );
    // A new challenge operates, because a passkey answer does not count on the user.
    let options = step_up_options(&world, &ada);
    let credential = authenticator.get(options_ok(&options), None);
    assert_eq!(step_up(&world, &ada, &credential).status, 200);
}

#[test]
fn pky_12_tfa_7_a_wrong_answer_keeps_the_webauthn_challenge_of_a_pending_sign_in() {
    let authenticator = Authenticator::new(1);
    let (world, ada) = registered(&authenticator);
    // Three pending sign-ins with four wrong answers each: twelve wrong answers of the user.
    for _ in 0..3 {
        let flow = pending(&world, ada.user);
        let options = flow.options(&world);
        let credential = authenticator.get(options_ok(&options), None);
        for _ in 0..4 {
            let wrong = flow.verify(&world, &with_wrong_signature(&credential));
            assert_eq!(wrong.code(), INVALID_CREDENTIALS);
        }
        // The identifier limit of ARC-7 applies to each answer. This test is not about it.
        world.advance(61);
    }
    // The wrong answers did not end the WebAuthn challenge, and they did not count on the user.
    let flow = pending(&world, ada.user);
    let options = flow.options(&world);
    let credential = authenticator.get(options_ok(&options), None);
    assert_eq!(
        flow.verify(&world, &with_wrong_signature(&credential))
            .code(),
        INVALID_CREDENTIALS
    );
    let open = |world: &World| {
        let challenges = world.ports.store.challenges().into_iter();
        let open = challenges.filter(|c| {
            c.purpose == pqauth_core::challenge::ChallengePurpose::PasskeySecondFactor
                && c.consumed_at.is_none()
        });
        open.count()
    };
    let before = open(&world);
    assert_eq!(flow.verify(&world, &credential).status, 200);
    // The correct answer claimed the WebAuthn challenge.
    assert_eq!(open(&world), before - 1);
}

#[test]
fn pky_12_tfa_7_a_wrong_answer_counts_on_the_five_answers_of_the_pending_sign_in() {
    let authenticator = Authenticator::new(1);
    let (world, ada) = registered(&authenticator);
    let flow = pending(&world, ada.user);
    let options = flow.options(&world);
    let credential = authenticator.get(options_ok(&options), None);
    for _ in 0..5 {
        let wrong = flow.verify(&world, &with_wrong_signature(&credential));
        assert_eq!(wrong.code(), INVALID_CREDENTIALS);
        // The limit of the address (ARC-7) is not the subject of this test.
        world.advance(13);
    }
    assert_eq!(
        flow.verify(&world, &credential).code(),
        (410, "challenge_consumed")
    );
}

/// Calls the verifier of the method `passkey` with `credential`, for the pending sign-in
/// `pending`, or for a step-up of the session of `caller` (PKY-12). Gives the error code.
fn verify_directly(
    world: &World,
    caller: pqauth_core::Caller,
    user: UserId,
    pending: Option<ChallengeId>,
    credential: &Value,
) -> Result<(), pqauth_core::ErrorCode> {
    use pqauth_core::contracts::FactorKind;
    let cx = now_or_never(pqauth_core::Cx::resolve(&world.auth, caller))
        .unwrap()
        .unwrap();
    let verifiers = world.auth.contracts().factor_verifiers();
    let verifier = verifiers
        .iter()
        .find(|verifier| verifier.kind() == FactorKind::Passkey)
        .unwrap();
    let body = json!({"method": "passkey", "credential": credential}).to_string();
    let input = pqauth_core::feature::RawInput {
        body: body.as_bytes(),
    };
    now_or_never(verifier.verify_answer(&cx, user, pending, input))
        .unwrap()
        .map(|_| ())
        .map_err(|error| error.code())
}

#[test]
fn pky_12_the_verifier_accepts_a_correct_answer_of_a_pending_sign_in_one_time() {
    let authenticator = Authenticator::new(1);
    let (world, ada) = registered(&authenticator);
    let flow = pending(&world, ada.user);
    let options = flow.options(&world);
    let credential = authenticator.get(options_ok(&options), None);
    // The test calls the verifier, not the kernel. Thus the pending sign-in stays open, and only
    // the claim of the WebAuthn challenge refuses the second call.
    let verify = || {
        verify_directly(
            &world,
            Caller::default(),
            ada.user,
            Some(flow.id),
            &credential,
        )
    };
    assert_eq!(verify(), Ok(()));
    assert_eq!(verify(), Err(pqauth_core::ErrorCode::InvalidCredentials));
}

#[test]
fn pky_12_ses_5_the_verifier_accepts_a_correct_step_up_answer_one_time() {
    let authenticator = Authenticator::new(1);
    let (world, ada) = registered(&authenticator);
    let options = step_up_options(&world, &ada);
    let credential = authenticator.get(options_ok(&options), None);
    let caller = || Caller {
        credential: Some(pqauth_types::Secret::new(ada.secret.clone())),
        ..Caller::default()
    };
    let verify = || verify_directly(&world, caller(), ada.user, None, &credential);
    assert_eq!(verify(), Ok(()));
    assert_eq!(verify(), Err(pqauth_core::ErrorCode::InvalidCredentials));
}
