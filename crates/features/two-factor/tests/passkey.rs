//! The passkey as a second factor (PKY-12): the choice of the user, the gate, the answer, the
//! notices and the rule of TFA-8.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use pqauth_core::contracts::{Authenticated, FactorKind, has_second_factor};
use pqauth_core::mail::{OutboundEmail, SecondFactorChange};
use pqauth_core::session::{AuthMethod, Strength};
use pqauth_core::sign_in::{SignInOutcome, complete_sign_in};
use pqauth_core::{Caller, Cx};
use pqauth_testkit::{TestPorts, now_or_never};
use pqauth_two_factor::TwoFactorConfig;
use pqauth_two_factor::store::TwoFactorStore as _;
use pqauth_types::UserId;
use world::passkey::FakePasskeys;
use world::{Browser, World, json, problem, text, without_limits};

/// A world with the fake passkeys feature, and the setting `required_for_all` if `required`.
fn world_with(required: bool) -> (World, FakePasskeys) {
    let passkeys = FakePasskeys::default();
    let feature = passkeys.clone();
    let mut config = TwoFactorConfig::default();
    config.required_for_all = required;
    let world = World::configured(
        TestPorts::new(),
        config,
        |ports| ports.store.clone(),
        move |builder| without_limits(builder).feature(feature),
    );
    (world, passkeys)
}

fn world() -> (World, FakePasskeys) {
    world_with(false)
}

/// Turns on the choice for `user` with a fresh session, and gives the response body.
fn enable(world: &World, user: UserId) -> serde_json::Value {
    let mut browser = world.session_browser(user, 90);
    let response = browser.post(world, "/v1/two-factor/passkey", "{}");
    assert_eq!(response.status(), 200, "{}", text(&response));
    json(&response)
}

fn choice(world: &World, user: UserId) -> bool {
    now_or_never(world.ports.store.has_passkey_factor(user))
        .unwrap()
        .unwrap()
}

fn changes(world: &World) -> Vec<SecondFactorChange> {
    let change = |message| match message {
        OutboundEmail::SecondFactorChanged(message) => Some(message.change),
        _ => None,
    };
    world.messages().into_iter().filter_map(change).collect()
}

/// Signs `user` in with `method` as the first factor, and gives the outcome. An email link
/// needs no confirmation of the browser (SES-10).
fn first_factor(world: &World, user: UserId, method: AuthMethod) -> SignInOutcome {
    let cx = Cx::new(&world.auth, Caller::default());
    let strength = if method == AuthMethod::Passkey {
        Strength::PostQuantum
    } else {
        Strength::Symmetric
    };
    let attempt = Authenticated::new(user).method(method, strength);
    now_or_never(complete_sign_in(&cx, attempt))
        .unwrap()
        .unwrap()
}

fn methods(outcome: SignInOutcome) -> Vec<FactorKind> {
    match outcome {
        SignInOutcome::ChallengeRequired { methods, .. } => methods,
        other => panic!("{other:?}"),
    }
}

#[test]
fn pky_12_a_user_with_no_passkey_cannot_turn_on_the_choice() {
    let (world, _) = world();
    let user = world.user(1);
    let mut browser = world.session_browser(user, 1);
    let response = browser.post(&world, "/v1/two-factor/passkey", "{}");
    assert_eq!(problem(&response), (409, String::from("conflict")));
    assert!(!choice(&world, user));
}

#[test]
fn pky_12_the_choice_needs_a_fresh_session() {
    let (world, passkeys) = world();
    let user = world.user(1);
    passkeys.add(user);
    let mut browser = world.session_browser(user, 1);
    world.advance(core::time::Duration::from_hours(1));
    for response in [
        browser.post(&world, "/v1/two-factor/passkey", "{}"),
        browser.delete(&world, "/v1/two-factor/passkey"),
    ] {
        assert_eq!(
            problem(&response),
            (403, String::from("reauthentication_required"))
        );
    }
    let response = Browser::default().post(&world, "/v1/two-factor/passkey", "{}");
    assert_eq!(problem(&response), (401, String::from("unauthenticated")));
    assert!(!choice(&world, user));
}

#[test]
fn pky_12_turning_on_the_choice_gives_ten_recovery_codes_one_time() {
    let (world, passkeys) = world();
    let user = world.user(1);
    passkeys.add(user);
    let body = enable(&world, user);
    assert_eq!(body["recovery_codes"].as_array().unwrap().len(), 10);
    assert!(choice(&world, user));
    let mut browser = world.session_browser(user, 2);
    let response = browser.post(&world, "/v1/two-factor/passkey", "{}");
    assert_eq!(problem(&response), (409, String::from("already_exists")));
    let status = json(&browser.get(&world, "/v1/two-factor"));
    assert_eq!(status["passkey"], true);
    assert_eq!(status["totp"], serde_json::Value::Null);
    assert_eq!(status["recovery_codes"], 10);
    assert_eq!(changes(&world), [SecondFactorChange::Added]);
}

#[test]
fn pky_12_with_totp_the_codes_stay_and_the_list_is_empty() {
    let (world, passkeys) = world();
    let user = world.user(1);
    passkeys.add(user);
    let (_, codes) = world.enrolled(user);
    let body = enable(&world, user);
    assert_eq!(body["recovery_codes"], serde_json::json!([]));
    // An old code still operates.
    let (id, mut browser) = world.pending(user);
    let answer = serde_json::json!({"method": "recovery_code", "code": codes[0]});
    let response = world.verify(&mut browser, id, &answer);
    assert_eq!(response.status(), 200, "{}", text(&response));
}

#[test]
fn pky_12_the_status_shows_no_choice_by_default() {
    let (world, _) = world();
    let user = world.user(1);
    let mut browser = world.session_browser(user, 1);
    assert_eq!(
        json(&browser.get(&world, "/v1/two-factor"))["passkey"],
        false
    );
}

#[test]
fn pky_12_the_gate_offers_the_passkey_and_a_recovery_code() {
    let (world, passkeys) = world();
    let user = world.user(1);
    passkeys.add(user);
    enable(&world, user);
    let offered = methods(first_factor(&world, user, AuthMethod::EmailLink));
    assert_eq!(offered, [FactorKind::Passkey, FactorKind::RecoveryCode]);
    world.enrolled(user);
    let offered = methods(first_factor(&world, user, AuthMethod::EmailLink));
    assert_eq!(
        offered,
        [
            FactorKind::Totp,
            FactorKind::Passkey,
            FactorKind::RecoveryCode
        ]
    );
}

#[test]
fn pky_12_a_passkey_answer_completes_the_sign_in_with_assurance_2() {
    let (world, passkeys) = world();
    let user = world.user(1);
    passkeys.add(user);
    enable(&world, user);
    let (id, mut browser) = world.pending(user);
    let answer = serde_json::json!({"method": "passkey", "credential": "present"});
    let response = world.verify(&mut browser, id, &answer);
    assert_eq!(response.status(), 200, "{}", text(&response));
    let session = json(&browser.get(&world, "/v1/session"));
    assert_eq!(session["session"]["assurance"], 2);
}

#[test]
fn pky_12_the_passkey_of_a_different_user_is_a_wrong_answer() {
    let (world, passkeys) = world();
    let user = world.user(1);
    let other = world.user(2);
    passkeys.add(user);
    enable(&world, user);
    passkeys.remove(user);
    passkeys.add(other);
    // The fake gives the method only to a user with a passkey. Thus the user has no factor.
    assert!(matches!(
        first_factor(&world, user, AuthMethod::EmailLink),
        SignInOutcome::Complete(_)
    ));
    passkeys.add(user);
    let (id, mut browser) = world.pending(user);
    passkeys.remove(user);
    let answer = serde_json::json!({"method": "passkey", "credential": "present"});
    let response = world.verify(&mut browser, id, &answer);
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
}

#[test]
fn pky_12_the_choice_has_an_effect_only_while_the_user_has_a_passkey() {
    let (world, passkeys) = world();
    let user = world.user(1);
    passkeys.add(user);
    enable(&world, user);
    passkeys.remove(user);
    let cx = Cx::new(&world.auth, Caller::default());
    assert!(!now_or_never(has_second_factor(&cx, user)).unwrap().unwrap());
    assert!(matches!(
        first_factor(&world, user, AuthMethod::EmailLink),
        SignInOutcome::Complete(_)
    ));
    // The choice stays. A new passkey is a second factor immediately.
    assert!(choice(&world, user));
    passkeys.add(user);
    assert!(now_or_never(has_second_factor(&cx, user)).unwrap().unwrap());
    let offered = methods(first_factor(&world, user, AuthMethod::EmailLink));
    assert_eq!(offered, [FactorKind::Passkey, FactorKind::RecoveryCode]);
}

#[test]
fn pky_12_after_a_passkey_sign_in_the_same_passkey_is_not_a_second_factor() {
    let (world, passkeys) = world();
    let user = world.user(1);
    passkeys.add(user);
    enable(&world, user);
    assert!(matches!(
        first_factor(&world, user, AuthMethod::Passkey),
        SignInOutcome::Complete(_)
    ));
    world.enrolled(user);
    let offered = methods(first_factor(&world, user, AuthMethod::Passkey));
    assert_eq!(offered, [FactorKind::Totp, FactorKind::RecoveryCode]);
}

#[test]
fn pky_12_turning_off_the_choice_deletes_the_last_codes_and_keeps_the_passkeys() {
    let (world, passkeys) = world();
    let user = world.user(1);
    passkeys.add(user);
    enable(&world, user);
    let mut browser = world.session_browser(user, 2);
    let response = browser.delete(&world, "/v1/two-factor/passkey");
    assert_eq!(response.status(), 204, "{}", text(&response));
    assert!(!choice(&world, user));
    let status = json(&browser.get(&world, "/v1/two-factor"));
    assert_eq!(status["passkey"], false);
    assert_eq!(status["recovery_codes"], 0);
    let response = browser.delete(&world, "/v1/two-factor/passkey");
    assert_eq!(problem(&response), (404, String::from("not_found")));
    assert_eq!(
        changes(&world),
        [SecondFactorChange::Added, SecondFactorChange::Removed]
    );
    // The passkey stays a sign-in method: the fake still has it.
    assert!(matches!(
        first_factor(&world, user, AuthMethod::EmailLink),
        SignInOutcome::Complete(_)
    ));
}

#[test]
fn pky_12_tfa_8_the_user_cannot_remove_the_choice_when_it_is_the_last_factor() {
    let (world, passkeys) = world_with(true);
    let user = world.user(1);
    passkeys.add(user);
    enable(&world, user);
    let mut browser = world.session_browser(user, 2);
    let response = browser.delete(&world, "/v1/two-factor/passkey");
    assert_eq!(problem(&response), (409, String::from("conflict")));
    assert!(choice(&world, user));
}

#[test]
fn pky_12_tfa_8_with_two_factors_the_user_can_remove_one() {
    for remove in ["/v1/two-factor/totp", "/v1/two-factor/passkey"] {
        let (world, passkeys) = world_with(true);
        let user = world.user(1);
        passkeys.add(user);
        enable(&world, user);
        // The choice satisfies the rule. Thus the enrollment of TOTP is through the session.
        world.enrolled(user);
        let mut browser = world.session_browser(user, 2);
        let response = browser.delete(&world, remove);
        assert_eq!(response.status(), 204, "{remove}: {}", text(&response));
        // The other factor is now the last factor.
        let other = if remove.ends_with("totp") {
            "/v1/two-factor/passkey"
        } else {
            "/v1/two-factor/totp"
        };
        let response = browser.delete(&world, other);
        assert_eq!(
            problem(&response),
            (409, String::from("conflict")),
            "{other}"
        );
    }
}

#[test]
fn pky_12_tfa_8_the_choice_without_a_passkey_is_not_a_different_factor() {
    let (world, passkeys) = world_with(true);
    let user = world.user(1);
    passkeys.add(user);
    enable(&world, user);
    world.enrolled(user);
    passkeys.remove(user);
    let mut browser = world.session_browser(user, 2);
    let response = browser.delete(&world, "/v1/two-factor/totp");
    assert_eq!(problem(&response), (409, String::from("conflict")));
}

#[test]
fn pky_12_tfa_8_a_passkey_sign_in_without_user_verification_under_the_rule_asks_for_totp() {
    let (world, passkeys) = world_with(true);
    let user = world.user(1);
    passkeys.add(user);
    enable(&world, user);
    let offered = methods(first_factor(&world, user, AuthMethod::Passkey));
    assert_eq!(offered, [FactorKind::TotpEnrollment]);
}

#[test]
fn pky_12_ses_5_totp_is_not_a_step_up_method_of_a_user_with_only_the_choice() {
    let (world, passkeys) = world();
    let user = world.user(1);
    passkeys.add(user);
    enable(&world, user);
    let cx = Cx::new(&world.auth, Caller::default());
    let listed = now_or_never(pqauth_core::step_up::step_up_methods(
        &cx,
        user,
        pqauth_core::route::Requirement::FreshSecondFactor,
    ))
    .unwrap()
    .unwrap();
    assert!(
        !listed.contains(&pqauth_core::contracts::StepUpMethod::Totp),
        "{listed:?}"
    );
    assert!(listed.contains(&pqauth_core::contracts::StepUpMethod::RecoveryCode));
}

#[test]
fn pky_12_the_passkey_choice_is_the_stored_choice() {
    use pqauth_core::contracts::has_passkey_choice;
    let (world, passkeys) = world();
    let user = world.user(1);
    passkeys.add(user);
    let cx = Cx::new(&world.auth, Caller::default());
    let on = |cx: &Cx<'_>| now_or_never(has_passkey_choice(cx, user)).unwrap().unwrap();
    world.enrolled(user);
    assert!(!on(&cx));
    enable(&world, user);
    assert!(on(&cx));
    // The choice stays also while the user has no passkey.
    passkeys.remove(user);
    assert!(on(&cx));
    let mut browser = world.session_browser(user, 3);
    let response = browser.delete(&world, "/v1/two-factor/passkey");
    assert_eq!(response.status(), 204, "{}", text(&response));
    assert!(!on(&cx));
}

#[test]
fn pky_12_ses_5_a_passkey_with_the_choice_off_does_not_stop_a_weak_step_up() {
    use pqauth_core::step_up::check_weak_step_up;
    let (world, passkeys) = world();
    let user = world.user(1);
    passkeys.add(user);
    let cx = Cx::new(&world.auth, Caller::default());
    let weak = |cx: &Cx<'_>| now_or_never(check_weak_step_up(cx, user)).unwrap();
    assert!(weak(&cx).is_ok());
    // The list has the passkey also with the choice off.
    let listed = now_or_never(pqauth_core::step_up::step_up_methods(
        &cx,
        user,
        pqauth_core::route::Requirement::FreshSession,
    ))
    .unwrap()
    .unwrap();
    assert!(
        listed.contains(&pqauth_core::contracts::StepUpMethod::Passkey),
        "{listed:?}"
    );
    enable(&world, user);
    let error = weak(&cx).unwrap_err();
    assert_eq!(
        error.code(),
        pqauth_core::ErrorCode::ReauthenticationRequired
    );
}

/// A world with the fake passkeys feature and the setting `refuse_codes_with_passkey`.
fn refusing() -> (World, FakePasskeys) {
    let passkeys = FakePasskeys::default();
    let feature = passkeys.clone();
    let mut config = TwoFactorConfig::default();
    config.refuse_codes_with_passkey = true;
    let world = World::configured(
        TestPorts::new(),
        config,
        |ports| ports.store.clone(),
        move |builder| without_limits(builder).feature(feature),
    );
    (world, passkeys)
}

/// Proves presence again with `body` in a fresh session of `user` (SES-5). Gives the status and
/// the problem code.
fn step_up_with(world: &World, user: UserId, body: &serde_json::Value) -> (u16, String) {
    let n = 70 + u8::try_from(world.ports.store.session_count(user)).unwrap();
    let mut browser = world.session_browser(user, n);
    let response = browser.post(world, "/v1/reauthenticate", &body.to_string());
    let status = response.status().as_u16();
    if status == 200 {
        return (status, String::new());
    }
    problem(&response)
}

#[test]
fn pky_12_the_setting_that_refuses_codes_is_off_by_default() {
    assert!(!TwoFactorConfig::default().refuse_codes_with_passkey);
}

#[test]
fn pky_12_the_builder_refuses_the_setting_without_the_passkeys_feature() {
    let ports = TestPorts::new();
    let mut config = TwoFactorConfig::default();
    config.refuse_codes_with_passkey = true;
    let feature = pqauth_two_factor::TwoFactor::new(config, ports.store.clone());
    let result = pqauth_testkit::builder(&ports)
        .unwrap()
        .feature(feature)
        .build();
    let error = result.err().unwrap();
    assert!(
        error
            .problems()
            .contains(&pqauth_core::ConfigProblem::MissingFactor {
                feature: pqauth_core::feature::FeatureId::TwoFactor,
                factor: FactorKind::Passkey,
            })
    );
}

#[test]
fn pky_12_with_the_setting_the_gate_offers_only_the_passkey_and_a_recovery_code() {
    let (world, passkeys) = refusing();
    let user = world.user(1);
    passkeys.add(user);
    // A user with TOTP and a passkey gets the rule also if the choice is off.
    world.enrolled(user);
    let offered = methods(first_factor(&world, user, AuthMethod::EmailLink));
    assert_eq!(offered, [FactorKind::Passkey, FactorKind::RecoveryCode]);
    enable(&world, user);
    let offered = methods(first_factor(&world, user, AuthMethod::EmailLink));
    assert_eq!(offered, [FactorKind::Passkey, FactorKind::RecoveryCode]);
}

#[test]
fn pky_12_with_the_setting_the_server_refuses_a_totp_code_that_the_client_sends() {
    let (world, passkeys) = refusing();
    let user = world.user(1);
    passkeys.add(user);
    let (secret, codes) = world.enrolled(user);
    let (id, mut browser) = world.pending(user);
    let totp = serde_json::json!({"method": "totp", "code": world.code(&secret)});
    let response = world.verify(&mut browser, id, &totp);
    assert_eq!(problem(&response), (422, String::from("validation_failed")));
    let totp = serde_json::json!({"method": "totp", "code": world.code(&secret)});
    assert_eq!(
        step_up_with(&world, user, &totp),
        (422, String::from("validation_failed"))
    );
    // A recovery code always operates, because a user can lose the device.
    let recovery = serde_json::json!({"method": "recovery_code", "code": codes[0]});
    let response = world.verify(&mut browser, id, &recovery);
    assert_eq!(response.status(), 200, "{}", text(&response));
    let recovery = serde_json::json!({"method": "recovery_code", "code": codes[1]});
    assert_eq!(step_up_with(&world, user, &recovery).0, 200);
}

#[test]
fn pky_12_with_the_setting_the_step_up_list_has_no_code() {
    use pqauth_core::contracts::StepUpMethod;
    let (world, passkeys) = refusing();
    let user = world.user(1);
    passkeys.add(user);
    world.enrolled(user);
    let cx = Cx::new(&world.auth, Caller::default());
    let listed = now_or_never(pqauth_core::step_up::step_up_methods(
        &cx,
        user,
        pqauth_core::route::Requirement::FreshSecondFactor,
    ))
    .unwrap()
    .unwrap();
    assert_eq!(listed, [StepUpMethod::Passkey, StepUpMethod::RecoveryCode]);
}

#[test]
fn pky_12_the_setting_does_not_apply_to_a_user_with_no_second_factor() {
    let (world, passkeys) = refusing();
    let user = world.user(1);
    passkeys.add(user);
    assert!(matches!(
        first_factor(&world, user, AuthMethod::EmailLink),
        SignInOutcome::Complete(_)
    ));
    // A user with TOTP and no passkey keeps TOTP.
    let other = world.user(2);
    let (secret, _) = world.enrolled(other);
    let offered = methods(first_factor(&world, other, AuthMethod::EmailLink));
    assert_eq!(offered, [FactorKind::Totp, FactorKind::RecoveryCode]);
    let totp = serde_json::json!({"method": "totp", "code": world.code(&secret)});
    assert_eq!(step_up_with(&world, other, &totp).0, 200);
}

#[test]
fn pky_12_after_a_passkey_sign_in_the_setting_does_not_apply() {
    let (world, passkeys) = refusing();
    let user = world.user(1);
    passkeys.add(user);
    world.enrolled(user);
    let offered = methods(first_factor(&world, user, AuthMethod::Passkey));
    assert_eq!(offered, [FactorKind::Totp, FactorKind::RecoveryCode]);
}

/// Gives `true` if `user` has an active TOTP factor.
fn totp_active(world: &World, user: UserId) -> bool {
    let found = now_or_never(world.ports.store.find_totp(user))
        .unwrap()
        .unwrap();
    found.is_some_and(|row| row.status == pqauth_two_factor::store::TotpStatus::Active)
}

#[test]
fn pky_12_tfa_8_a_removal_of_the_choice_during_the_removal_of_totp_keeps_totp() {
    let (world, passkeys) = world_with(true);
    let user = world.user(1);
    passkeys.add(user);
    enable(&world, user);
    world.enrolled(user);
    let mut browser = world.session_browser(user, 2);
    // A different request removes the choice after the read of the passkey.
    let store = world.ports.store.clone();
    passkeys.after_available(move || {
        assert!(
            now_or_never(store.disable_passkey_factor(user))
                .unwrap()
                .unwrap()
        );
    });
    let response = browser.delete(&world, "/v1/two-factor/totp");
    assert_eq!(problem(&response), (409, String::from("conflict")));
    assert!(totp_active(&world, user));
    assert!(!choice(&world, user));
}

#[test]
fn pky_12_tfa_8_a_removal_of_totp_during_the_removal_of_the_choice_keeps_the_choice() {
    use world::double::Hooked;

    let passkeys = FakePasskeys::default();
    let feature = passkeys.clone();
    let mut config = TwoFactorConfig::default();
    config.required_for_all = true;
    let double = std::sync::OnceLock::new();
    let world = World::configured(
        TestPorts::new(),
        config,
        |ports| {
            double
                .get_or_init(|| Hooked::new(ports.store.clone()))
                .clone()
        },
        move |builder| without_limits(builder).feature(feature),
    );
    let double = double.get().unwrap();
    let user = world.user(1);
    passkeys.add(user);
    enable(&world, user);
    world.enrolled(user);
    let mut browser = world.session_browser(user, 2);
    // A different request removes TOTP after a read of the factor, if the route reads it.
    double.after_find(move |store| {
        assert!(now_or_never(store.delete_totp(user)).unwrap().unwrap());
    });
    let response = browser.delete(&world, "/v1/two-factor/passkey");
    // The user keeps one second factor in each sequence.
    assert!(
        totp_active(&world, user) || choice(&world, user),
        "{}",
        text(&response)
    );
    if response.status() == 204 {
        assert!(totp_active(&world, user));
    } else {
        assert_eq!(problem(&response), (409, String::from("conflict")));
    }
}

#[test]
fn pky_12_tfa_8_a_factor_that_the_user_does_not_have_gives_not_found_under_the_rule() {
    let (world, passkeys) = world_with(true);
    let user = world.user(1);
    let mut browser = world.session_browser(user, 1);
    // No factor and no passkey.
    let response = browser.delete(&world, "/v1/two-factor/totp");
    assert_eq!(problem(&response), (404, String::from("not_found")));
    let response = browser.delete(&world, "/v1/two-factor/passkey");
    assert_eq!(problem(&response), (404, String::from("not_found")));
    // The choice and no TOTP.
    passkeys.add(user);
    enable(&world, user);
    let mut browser = world.session_browser(user, 2);
    let response = browser.delete(&world, "/v1/two-factor/totp");
    assert_eq!(problem(&response), (404, String::from("not_found")));
    assert!(choice(&world, user));
}

#[test]
fn pky_12_tfa_8_without_the_rule_the_user_can_remove_the_two_factors() {
    let (world, passkeys) = world();
    let user = world.user(1);
    passkeys.add(user);
    enable(&world, user);
    world.enrolled(user);
    let mut browser = world.session_browser(user, 2);
    let response = browser.delete(&world, "/v1/two-factor/totp");
    assert_eq!(response.status(), 204, "{}", text(&response));
    let response = browser.delete(&world, "/v1/two-factor/passkey");
    assert_eq!(response.status(), 204, "{}", text(&response));
    assert!(!totp_active(&world, user));
    assert!(!choice(&world, user));
    let status = json(&browser.get(&world, "/v1/two-factor"));
    assert_eq!(status["recovery_codes"], 0);
}

#[test]
fn pky_12_tfa_7_a_refused_totp_code_in_a_sign_in_does_not_count_on_the_user() {
    let (world, passkeys) = refusing();
    let user = world.user(1);
    passkeys.add(user);
    let (secret, codes) = world.enrolled(user);
    // Twelve refused codes in three pending sign-ins: more than the ten answers of the user.
    for _ in 0..3 {
        let (id, mut browser) = world.pending(user);
        for _ in 0..4 {
            let totp = serde_json::json!({"method": "totp", "code": world.code(&secret)});
            let response = world.verify(&mut browser, id, &totp);
            assert_eq!(problem(&response), (422, String::from("validation_failed")));
        }
    }
    // The kernel refused the method before it examined the answer. Thus the user has no lock.
    let (id, mut browser) = world.pending(user);
    let recovery = serde_json::json!({"method": "recovery_code", "code": codes[0]});
    let response = world.verify(&mut browser, id, &recovery);
    assert_eq!(response.status(), 200, "{}", text(&response));
}

#[test]
fn pky_12_tfa_7_a_refused_totp_code_in_a_step_up_counts_on_the_user() {
    let (world, passkeys) = refusing();
    let user = world.user(1);
    passkeys.add(user);
    let (secret, codes) = world.enrolled(user);
    for _ in 0..10 {
        let totp = serde_json::json!({"method": "totp", "code": world.code(&secret)});
        assert_eq!(
            step_up_with(&world, user, &totp),
            (422, String::from("validation_failed"))
        );
    }
    // The ten refused codes used the ten answers of the user (TFA-7).
    let recovery = serde_json::json!({"method": "recovery_code", "code": codes[0]});
    assert_eq!(
        step_up_with(&world, user, &recovery),
        (429, String::from("rate_limited"))
    );
}

// PKY-14: the classical passkey after the application removed the verifier.

#[test]
fn pky_14_after_the_verifier_is_removed_the_choice_keeps_the_second_factor() {
    let (world, passkeys) = world();
    let user = world.user(1);
    passkeys.add(user);
    let codes = enable(&world, user)["recovery_codes"].clone();
    passkeys.unverifiable(user);
    let cx = Cx::new(&world.auth, Caller::default());
    assert_eq!(
        now_or_never(has_second_factor(&cx, user)).unwrap().ok(),
        Some(true)
    );
    // The gate offers the recovery codes, but not the passkey.
    let offered = methods(first_factor(&world, user, AuthMethod::EmailLink));
    assert_eq!(offered, [FactorKind::RecoveryCode]);
    // A recovery code always operates.
    let (id, mut browser) = world.pending(user);
    let recovery = serde_json::json!({"method": "recovery_code", "code": codes[0]});
    let response = world.verify(&mut browser, id, &recovery);
    assert_eq!(response.status(), 200, "{}", text(&response));
}

#[test]
fn pky_14_after_the_verifier_is_removed_the_gate_offers_each_other_factor() {
    use pqauth_core::contracts::StepUpMethod;
    let (world, passkeys) = world();
    let user = world.user(1);
    passkeys.add(user);
    world.enrolled(user);
    enable(&world, user);
    passkeys.unverifiable(user);
    let offered = methods(first_factor(&world, user, AuthMethod::EmailLink));
    assert_eq!(offered, [FactorKind::Totp, FactorKind::RecoveryCode]);
    let cx = Cx::new(&world.auth, Caller::default());
    let listed = now_or_never(pqauth_core::step_up::step_up_methods(
        &cx,
        user,
        pqauth_core::route::Requirement::FreshSecondFactor,
    ))
    .unwrap()
    .unwrap();
    assert_eq!(listed, [StepUpMethod::Totp, StepUpMethod::RecoveryCode]);
}

#[test]
fn pky_14_with_the_setting_and_without_the_verifier_a_totp_code_operates() {
    let (world, passkeys) = refusing();
    let user = world.user(1);
    passkeys.add(user);
    let (secret, codes) = world.enrolled(user);
    // With the verifier, the setting refuses the code (PKY-12).
    let offered = methods(first_factor(&world, user, AuthMethod::EmailLink));
    assert_eq!(offered, [FactorKind::Passkey, FactorKind::RecoveryCode]);
    // Without the verifier, the user has no passkey that can answer. Thus the code operates.
    passkeys.unverifiable(user);
    let offered = methods(first_factor(&world, user, AuthMethod::EmailLink));
    assert_eq!(offered, [FactorKind::Totp, FactorKind::RecoveryCode]);
    let totp = serde_json::json!({"method": "totp", "code": world.code(&secret)});
    assert_eq!(step_up_with(&world, user, &totp).0, 200);
    let recovery = serde_json::json!({"method": "recovery_code", "code": codes[0]});
    assert_eq!(step_up_with(&world, user, &recovery).0, 200);
}
