//! The second factor at sign-in and at step-up (TFA-1, TFA-3, TFA-4, TFA-7, TFA-8).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;

use pqauth_core::contracts::{FactorKind, has_second_factor};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::sign_in::SignInOutcome;
use pqauth_core::{Caller, Cx};
use pqauth_testkit::now_or_never;
use pqauth_two_factor::totp;
use world::{World, json, problem, text};

fn totp_answer(code: &str) -> serde_json::Value {
    serde_json::json!({"method": "totp", "code": code})
}

fn recovery_answer(code: &str) -> serde_json::Value {
    serde_json::json!({"method": "recovery_code", "code": code})
}

/// Gives a six-digit code that is not `good`.
fn wrong(good: &str) -> &'static str {
    if good == "000000" { "000001" } else { "000000" }
}

#[test]
fn tfa_1_a_user_with_an_active_factor_must_answer_totp_or_a_recovery_code() {
    let world = World::new();
    let user = world.user(1);
    world.enrolled(user);
    let SignInOutcome::ChallengeRequired { methods, .. } = world.first_factor(user) else {
        panic!("the sign-in did not ask for a challenge");
    };
    assert_eq!(methods, [FactorKind::Totp, FactorKind::RecoveryCode]);
    assert_eq!(world.ports.store.session_count(user), 1);
}

#[test]
fn tfa_1_a_user_with_no_factor_or_a_pending_factor_gets_a_session() {
    let world = World::new();
    let user = world.user(1);
    assert!(matches!(
        world.first_factor(user),
        SignInOutcome::Complete(_)
    ));
    let mut browser = world.session_browser(user, 1);
    browser.post(&world, "/v1/two-factor/totp/enroll", "{}");
    assert!(matches!(
        world.first_factor(user),
        SignInOutcome::Complete(_)
    ));
}

#[test]
fn tfa_3_a_valid_totp_code_gives_a_session_with_assurance_2() {
    let world = World::new();
    let user = world.user(1);
    let (secret, _) = world.enrolled(user);
    let (id, mut browser) = world.pending(user);
    let response = world.verify(&mut browser, id, &totp_answer(&world.code(&secret)));
    assert_eq!(response.status(), 200, "{}", text(&response));
    let body = json(&response);
    assert_eq!(body["status"], "complete");
    assert_eq!(body["session"]["assurance"], 2);
}

#[test]
fn tfa_3_a_code_is_accepted_one_time_only() {
    let world = World::new();
    let user = world.user(1);
    let (secret, _) = world.enrolled(user);
    let code = world.code(&secret);
    let (id, mut browser) = world.pending(user);
    assert_eq!(
        world.verify(&mut browser, id, &totp_answer(&code)).status(),
        200
    );
    let (id, mut browser) = world.pending(user);
    let response = world.verify(&mut browser, id, &totp_answer(&code));
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
    // A code of an earlier step than the last accepted step is also refused.
    let earlier = world.code_at(&secret, -1);
    let response = world.verify(&mut browser, id, &totp_answer(&earlier));
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
    world.advance(Duration::from_secs(totp::STEP_SECONDS));
    let response = world.verify(&mut browser, id, &totp_answer(&world.code(&secret)));
    assert_eq!(response.status(), 200, "{}", text(&response));
}

#[test]
fn tfa_3_the_confirmation_code_cannot_answer_a_challenge() {
    let world = World::new();
    let user = world.user(1);
    let (secret, _) = world.enrolled(user);
    // `enrolled` moved the clock one step: the confirmation code is the code of step -1.
    let (id, mut browser) = world.pending(user);
    let response = world.verify(&mut browser, id, &totp_answer(&world.code_at(&secret, -1)));
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
}

#[test]
fn tfa_3_the_server_accepts_a_drift_of_one_step_and_not_two() {
    let world = World::new();
    let user = world.user(1);
    let (secret, _) = world.enrolled(user);
    world.advance(Duration::from_secs(10 * totp::STEP_SECONDS));
    let (id, mut browser) = world.pending(user);
    let response = world.verify(&mut browser, id, &totp_answer(&world.code_at(&secret, 2)));
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
    let response = world.verify(&mut browser, id, &totp_answer(&world.code_at(&secret, -2)));
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
    let response = world.verify(&mut browser, id, &totp_answer(&world.code_at(&secret, -1)));
    assert_eq!(response.status(), 200, "{}", text(&response));
    let (id, mut browser) = world.pending(user);
    let response = world.verify(&mut browser, id, &totp_answer(&world.code_at(&secret, 1)));
    assert_eq!(response.status(), 200, "{}", text(&response));
}

#[test]
fn tfa_7_five_wrong_answers_cancel_the_challenge() {
    let world = World::without_limits();
    let user = world.user(1);
    let (secret, _) = world.enrolled(user);
    let (id, mut browser) = world.pending(user);
    let good = world.code(&secret);
    for _ in 0..5 {
        let response = world.verify(&mut browser, id, &totp_answer(wrong(&good)));
        assert_eq!(
            problem(&response),
            (401, String::from("invalid_credentials"))
        );
    }
    let response = world.verify(&mut browser, id, &totp_answer(&good));
    assert_eq!(problem(&response).1, "challenge_consumed");
}

#[test]
fn tfa_4_a_recovery_code_gives_a_session_with_assurance_2_and_a_notice_with_the_count() {
    let world = World::new();
    let user = world.user(1);
    let (_, codes) = world.enrolled(user);
    let (id, mut browser) = world.pending(user);
    let response = world.verify(&mut browser, id, &recovery_answer(&codes[3]));
    assert_eq!(response.status(), 200, "{}", text(&response));
    assert_eq!(json(&response)["session"]["assurance"], 2);
    let remaining: Vec<u32> = world
        .messages()
        .into_iter()
        .filter_map(|message| match message {
            OutboundEmail::RecoveryCodeUsed(message) => Some(message.remaining),
            _ => None,
        })
        .collect();
    assert_eq!(remaining, [9]);
}

#[test]
fn tfa_4_a_recovery_code_works_one_time() {
    let world = World::new();
    let user = world.user(1);
    let (_, codes) = world.enrolled(user);
    let (id, mut browser) = world.pending(user);
    assert_eq!(
        world
            .verify(&mut browser, id, &recovery_answer(&codes[0]))
            .status(),
        200
    );
    let (id, mut browser) = world.pending(user);
    let response = world.verify(&mut browser, id, &recovery_answer(&codes[0]));
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
}

#[test]
fn tfa_4_a_recovery_code_in_uppercase_with_no_hyphens_is_accepted() {
    let world = World::new();
    let user = world.user(1);
    let (_, codes) = world.enrolled(user);
    let typed = codes[0].replace('-', "").to_uppercase();
    let (id, mut browser) = world.pending(user);
    let response = world.verify(&mut browser, id, &recovery_answer(&typed));
    assert_eq!(response.status(), 200, "{}", text(&response));
}

#[test]
fn tfa_4_the_recovery_code_of_a_different_user_is_refused() {
    let world = World::new();
    let first = world.user(1);
    let second = world.user(2);
    let (_, codes) = world.enrolled(first);
    world.enrolled(second);
    let (id, mut browser) = world.pending(second);
    let response = world.verify(&mut browser, id, &recovery_answer(&codes[0]));
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
}

#[test]
fn tfa_3_a_wrong_form_of_answer_is_a_wrong_answer() {
    let world = World::new();
    let user = world.user(1);
    world.enrolled(user);
    let (id, mut browser) = world.pending(user);
    for body in [
        serde_json::json!({"method": "totp"}),
        serde_json::json!({"method": "totp", "code": 123_456}),
        totp_answer("12345a"),
        recovery_answer("not-a-code"),
    ] {
        let response = world.verify(&mut browser, id, &body);
        assert_eq!(
            problem(&response),
            (401, String::from("invalid_credentials")),
            "{body}"
        );
    }
}

#[test]
fn tfa_8_the_kernel_gets_the_value_the_user_has_a_second_factor() {
    let world = World::new();
    let user = world.user(1);
    let cx = Cx::new(&world.auth, Caller::default());
    assert!(!now_or_never(has_second_factor(&cx, user)).unwrap().unwrap());
    let mut browser = world.session_browser(user, 1);
    browser.post(&world, "/v1/two-factor/totp/enroll", "{}");
    assert!(!now_or_never(has_second_factor(&cx, user)).unwrap().unwrap());
    let other = world.user(2);
    world.enrolled(other);
    assert!(
        now_or_never(has_second_factor(&cx, other))
            .unwrap()
            .unwrap()
    );
}

#[test]
fn ses_5_a_totp_step_up_gives_a_fresh_assurance_of_2() {
    let world = World::new();
    let user = world.user(1);
    let (secret, _) = world.enrolled(user);
    let mut browser = world.session_browser(user, 1);
    let response = browser.post(
        &world,
        "/v1/reauthenticate",
        &totp_answer(&world.code(&secret)).to_string(),
    );
    assert_eq!(response.status(), 200, "{}", text(&response));
    // The same code does not give a second step-up (TFA-3).
    let response = browser.post(
        &world,
        "/v1/reauthenticate",
        &totp_answer(&world.code(&secret)).to_string(),
    );
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
}

/// A world with the store double over the memory store, and with no limits by address or
/// identifier.
fn hooked_world() -> (World, world::double::Hooked) {
    let double = std::sync::OnceLock::new();
    let world = World::with_store(
        |ports| {
            double
                .get_or_init(|| world::double::Hooked::new(ports.store.clone()))
                .clone()
        },
        world::without_limits,
    );
    let double = double.get().unwrap().clone();
    (world, double)
}

/// Answers a challenge five times with a valid code, and checks that each answer gives a
/// server error and is not a wrong answer. The server examined five answers, thus it does
/// not examine the sixth answer (TFA-7).
fn five_server_errors(world: &World, secret: &str, user: pqauth_types::UserId) {
    let (id, mut browser) = world.pending(user);
    for _ in 0..5 {
        let response = world.verify(&mut browser, id, &totp_answer(&world.code(secret)));
        assert_eq!(problem(&response), (500, String::from("internal")));
    }
    let response = world.verify(&mut browser, id, &totp_answer(&world.code(secret)));
    assert_eq!(
        problem(&response),
        (410, String::from("challenge_consumed"))
    );
    assert_eq!(world.ports.store.challenge(id).unwrap().attempts, 0);
}

#[test]
fn tfa_7_a_store_error_in_a_verifier_is_a_server_error_and_not_a_wrong_answer() {
    let (world, double) = hooked_world();
    let user = world.user(1);
    let (secret, _) = world.enrolled(user);
    double.fail("accept_totp_step");
    five_server_errors(&world, &secret, user);
}

#[test]
fn tfa_7_a_secret_under_a_missing_key_is_a_server_error_and_not_a_wrong_answer() {
    use pqauth_crypto::seal::Sealed;
    use pqauth_two_factor::store::{TotpStatus, TwoFactorStore as _};

    let (world, double) = hooked_world();
    let user = world.user(1);
    let (secret, _) = world.enrolled(user);
    // The key ring has no key version 99.
    let mut row = now_or_never(double.inner.find_totp(user))
        .unwrap()
        .unwrap()
        .unwrap();
    let mut blob = row.secret.as_bytes().to_vec();
    blob[2..6].copy_from_slice(&99_u32.to_be_bytes());
    row.secret = Sealed::from_bytes(&blob);
    row.status = TotpStatus::Pending;
    let step = row.last_step.unwrap();
    let earlier = pqauth_types::Timestamp::from_unix_micros(0).unwrap();
    let store = &double.inner;
    assert!(now_or_never(store.delete_totp(user)).unwrap().unwrap());
    assert!(
        now_or_never(store.write_pending_totp(&row))
            .unwrap()
            .unwrap()
    );
    let activated = store.activate_totp(&row, step, world.now(), earlier, &[]);
    assert!(now_or_never(activated).unwrap().unwrap());
    five_server_errors(&world, &secret, user);
}

/// A world whose key ring has the fixture key as version 1 and a new key as version 2. The
/// version 2 is the current version (CRY-3).
fn rotated_world() -> (World, world::double::Hooked) {
    let double = std::sync::OnceLock::new();
    let world = World::with_store(
        |ports| {
            double
                .get_or_init(|| world::double::Hooked::new(ports.store.clone()))
                .clone()
        },
        |builder| {
            let old = pqauth_testkit::fixtures::root_key();
            let new = (2, pqauth_types::Secret::new(vec![0x43; 32]));
            builder.keyring(pqauth_core::Keyring::new([old, new]).unwrap())
        },
    );
    let double = double.get().unwrap().clone();
    (world, double)
}

/// Gives the row of `user` with the secret `secret` (base32) sealed under the version 1.
fn sealed_under_version_1(
    double: &world::double::Hooked,
    user: pqauth_types::UserId,
    secret: &str,
) -> pqauth_two_factor::store::StoredTotp {
    use pqauth_crypto::seal::{self, SealPurpose};
    use pqauth_two_factor::store::TwoFactorStore as _;

    let mut row = now_or_never(double.inner.find_totp(user))
        .unwrap()
        .unwrap()
        .unwrap();
    let key = pqauth_two_factor::base32::decode(secret).unwrap();
    row.secret = seal::seal(
        &pqauth_testkit::fixtures::keyring(),
        SealPurpose::TotpSeed,
        user.to_string().as_bytes(),
        &key,
        &pqauth_testkit::FakeEntropy::with_seed(5),
    )
    .unwrap();
    assert_eq!(row.secret.key_version(), Some(1));
    row
}

fn stored_version(double: &world::double::Hooked, user: pqauth_types::UserId) -> Option<u32> {
    use pqauth_two_factor::store::TwoFactorStore as _;

    let row = now_or_never(double.inner.find_totp(user))
        .unwrap()
        .unwrap()
        .unwrap();
    row.secret.key_version()
}

#[test]
fn cry_3_tfa_3_a_sign_in_seals_an_old_secret_again_with_the_current_key() {
    use pqauth_two_factor::store::{TotpStatus, TwoFactorStore as _};

    let (world, double) = rotated_world();
    let user = world.user(1);
    let (secret, _) = world.enrolled(user);
    let mut row = sealed_under_version_1(&double, user, &secret);
    row.status = TotpStatus::Pending;
    let step = row.last_step.unwrap();
    let earlier = pqauth_types::Timestamp::from_unix_micros(0).unwrap();
    let store = &double.inner;
    assert!(now_or_never(store.delete_totp(user)).unwrap().unwrap());
    assert!(
        now_or_never(store.write_pending_totp(&row))
            .unwrap()
            .unwrap()
    );
    let activated = store.activate_totp(&row, step, world.now(), earlier, &[]);
    assert!(now_or_never(activated).unwrap().unwrap());
    assert_eq!(stored_version(&double, user), Some(1));
    let (id, mut browser) = world.pending(user);
    let response = world.verify(&mut browser, id, &totp_answer(&world.code(&secret)));
    assert_eq!(response.status(), 200, "{}", text(&response));
    assert_eq!(stored_version(&double, user), Some(2));
    // The new seal opens: the next code of the same secret is valid.
    world.advance(Duration::from_secs(totp::STEP_SECONDS));
    let (id, mut browser) = world.pending(user);
    let response = world.verify(&mut browser, id, &totp_answer(&world.code(&secret)));
    assert_eq!(response.status(), 200, "{}", text(&response));
}

#[test]
fn cry_3_tfa_3_a_confirmation_seals_an_old_secret_again_with_the_current_key() {
    use pqauth_two_factor::store::TwoFactorStore as _;

    let (world, double) = rotated_world();
    let user = world.user(1);
    let mut browser = world.session_browser(user, 1);
    let response = browser.post(&world, "/v1/two-factor/totp/enroll", "{}");
    let secret = json(&response)["secret"].as_str().unwrap().to_owned();
    assert_eq!(stored_version(&double, user), Some(2));
    let row = sealed_under_version_1(&double, user, &secret);
    assert!(
        now_or_never(double.inner.write_pending_totp(&row))
            .unwrap()
            .unwrap()
    );
    let body = serde_json::json!({"code": world.code(&secret)}).to_string();
    let response = browser.post(&world, "/v1/two-factor/totp/confirm", &body);
    assert_eq!(response.status(), 200, "{}", text(&response));
    assert_eq!(stored_version(&double, user), Some(2));
}

/// Hooks whose `session_creating` hook fails (ARC-8).
struct FailingHook;

impl pqauth_core::hooks::Hooks for FailingHook {
    fn session_creating<'a>(
        &'a self,
        _session: &'a pqauth_core::hooks::SessionCreating,
    ) -> pqauth_core::ports::BoxFuture<
        'a,
        Result<pqauth_core::hooks::HookDecision, pqauth_core::hooks::HookError>,
    > {
        Box::pin(async { Err(pqauth_core::hooks::HookError) })
    }
}

#[test]
fn api_10_arc_8_the_verify_route_declares_the_hook_error_that_it_gives() {
    use pqauth_core::ErrorCode;
    use pqauth_core::kernel_routes::KERNEL_ROUTES;

    let world = World::with(|builder| builder.hooks(FailingHook));
    let user = world.user(1);
    let (secret, _) = world.enrolled(user);
    let (id, mut browser) = world.pending(user);
    let response = world.verify(&mut browser, id, &totp_answer(&world.code(&secret)));
    assert_eq!(problem(&response), (503, String::from("hook_unavailable")));
    let verify = KERNEL_ROUTES
        .iter()
        .find(|route| route.path == "/v1/challenges/{id}/verify")
        .unwrap();
    assert!(
        (verify.describe)()
            .errors
            .contains(&ErrorCode::HookUnavailable)
    );
}

#[test]
fn tfa_3_tfa_4_a_failed_notice_does_not_fail_the_use_of_a_recovery_code() {
    let entropy = world::double::FailingEntropy::new();
    let port = entropy.clone();
    let world = World::with(move |builder| builder.entropy(port));
    let user = world.user(1);
    let (_, codes) = world.enrolled(user);
    let (id, mut browser) = world.pending(user);
    world.messages();
    // The identifier of the notice is the first identifier after the use of the code.
    entropy.arm(1);
    let response = world.verify(&mut browser, id, &recovery_answer(&codes[0]));
    assert!(entropy.fired());
    assert_eq!(response.status(), 200, "{}", text(&response));
    assert_eq!(json(&response)["session"]["assurance"], 2);
    let notices = world
        .messages()
        .into_iter()
        .filter(|message| matches!(message, OutboundEmail::RecoveryCodeUsed(_)))
        .count();
    assert_eq!(notices, 0);
}

/// Gives the version and the count of rows of each root key, as `keys status` prints them.
fn key_rows(world: &World) -> Vec<(u32, u64)> {
    now_or_never(world.auth.key_status())
        .unwrap()
        .unwrap()
        .into_iter()
        .map(|status| (status.version, status.rows))
        .collect()
}

#[test]
fn cry_3_plt_3_key_status_counts_one_totp_row_under_an_old_key_version() {
    use pqauth_two_factor::store::TwoFactorStore as _;

    let (world, double) = rotated_world();
    let user = world.user(1);
    assert_eq!(key_rows(&world), [(1, 0), (2, 0)]);
    let mut browser = world.session_browser(user, 1);
    let response = browser.post(&world, "/v1/two-factor/totp/enroll", "{}");
    let secret = json(&response)["secret"].as_str().unwrap().to_owned();
    assert_eq!(key_rows(&world), [(1, 0), (2, 1)]);
    // The only row is a pending TOTP row under the version 1.
    let row = sealed_under_version_1(&double, user, &secret);
    let written = double.inner.write_pending_totp(&row);
    assert!(now_or_never(written).unwrap().unwrap());
    assert_eq!(key_rows(&world), [(1, 1), (2, 0)]);
}

#[test]
fn cry_3_plt_3_key_status_counts_an_active_factor_and_its_unused_recovery_codes() {
    let (world, _) = rotated_world();
    let user = world.user(1);
    let (_, codes) = world.enrolled(user);
    assert_eq!(key_rows(&world), [(1, 0), (2, 11)]);
    let (id, mut browser) = world.pending(user);
    let response = world.verify(&mut browser, id, &recovery_answer(&codes[0]));
    assert_eq!(response.status(), 200, "{}", text(&response));
    assert_eq!(key_rows(&world), [(1, 0), (2, 10)]);
}

#[test]
fn tfa_4_pwl_1_the_debug_form_of_a_verify_request_does_not_show_the_recovery_code() {
    use pqauth_core::contracts::FactorKind;
    use pqauth_core::feature::RawInput;
    use pqauth_core::sign_in::{CHALLENGE_COOKIE, VerifyChallengeInput, verify_challenge};
    use pqauth_types::Secret;

    let world = World::new();
    let user = world.user(1);
    let (_, codes) = world.enrolled(user);
    let (id, browser) = world.pending(user);
    let body = recovery_answer(&codes[0]).to_string();
    let request = RawInput {
        body: body.as_bytes(),
    };
    let form = format!("{request:?}");
    assert!(!form.contains(&codes[0]), "{form}");
    // The bytes of the code as a list of numbers are also a secret.
    let bytes = format!("{:?}", codes[0].as_bytes());
    assert!(!form.contains(&bytes[1..bytes.len() - 1]), "{form}");
    // The server accepts this request. Thus the code in it is a real code.
    let caller = Caller {
        challenge_binding: Some(Secret::new(browser.cookies[CHALLENGE_COOKIE].clone())),
        ..Caller::default()
    };
    let cx = Cx::new(&world.auth, caller);
    let input = VerifyChallengeInput {
        method: FactorKind::RecoveryCode,
        token: None,
        trust_device: false,
    };
    let reply = now_or_never(verify_challenge(&cx, id, &input, request)).unwrap();
    assert!(reply.is_ok());
}

#[test]
fn ses_5_the_step_up_methods_have_a_recovery_code_only_while_an_unused_code_remains() {
    use pqauth_core::contracts::StepUpMethod;
    use pqauth_core::route::Requirement;
    use pqauth_core::step_up::step_up_methods;

    let world = World::without_limits();
    let user = world.user(1);
    let cx = Cx::new(&world.auth, Caller::default());
    let list = || {
        now_or_never(step_up_methods(&cx, user, Requirement::FreshSecondFactor))
            .unwrap()
            .unwrap()
    };
    assert_eq!(list(), []);
    let (_, codes) = world.enrolled(user);
    assert_eq!(list(), [StepUpMethod::Totp, StepUpMethod::RecoveryCode]);
    for code in &codes {
        let (id, mut browser) = world.pending(user);
        let response = world.verify(&mut browser, id, &recovery_answer(code));
        assert_eq!(response.status(), 200, "{}", text(&response));
    }
    assert_eq!(list(), [StepUpMethod::Totp]);
}
