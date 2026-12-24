//! The routes that manage the factors of the user (TFA-3, TFA-4, TFA-8).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;

use pqauth_core::mail::{OutboundEmail, SecondFactorChange};
use pqauth_core::sign_in::SignInOutcome;
use pqauth_two_factor::base32;
use world::{World, json, problem, text};

#[test]
fn tfa_3_enroll_gives_an_otpauth_uri_with_base32_and_the_algorithm() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = world.session_browser(user, 1);
    let response = browser.post(&world, "/v1/two-factor/totp/enroll", "{}");
    assert_eq!(response.status(), 200, "{}", text(&response));
    let body = json(&response);
    let secret = body["secret"].as_str().unwrap();
    assert_eq!(base32::decode(secret).unwrap().len(), 32);
    let uri = body["otpauth_uri"].as_str().unwrap();
    assert_eq!(
        uri,
        format!(
            "otpauth://totp/pqauth:user1%40example.com?secret={secret}&issuer=pqauth&algorithm=SHA256&digits=6&period=30"
        )
    );
    let response = browser.get(&world, "/v1/two-factor");
    assert_eq!(json(&response)["totp"], "pending");
}

#[test]
fn tfa_3_two_enrollments_give_two_different_secrets_and_the_second_replaces_the_first() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = world.session_browser(user, 1);
    let first = json(&browser.post(&world, "/v1/two-factor/totp/enroll", "{}"));
    let second = json(&browser.post(&world, "/v1/two-factor/totp/enroll", "{}"));
    assert_ne!(first["secret"], second["secret"]);
    let old = world.code(first["secret"].as_str().unwrap());
    let new = world.code(second["secret"].as_str().unwrap());
    assert_ne!(old, new);
    let body = serde_json::json!({"code": old}).to_string();
    let response = browser.post(&world, "/v1/two-factor/totp/confirm", &body);
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
    let body = serde_json::json!({"code": new}).to_string();
    let response = browser.post(&world, "/v1/two-factor/totp/confirm", &body);
    assert_eq!(response.status(), 200, "{}", text(&response));
}

#[test]
fn tfa_3_confirm_makes_the_factor_active_and_gives_ten_recovery_codes() {
    let world = World::new();
    let user = world.user(1);
    let (_, codes) = world.enrolled(user);
    assert_eq!(codes.len(), 10);
    for code in &codes {
        let parts: Vec<&str> = code.split('-').collect();
        assert_eq!(parts.len(), 3, "{code}");
        assert!(parts.iter().all(|part| part.len() == 4), "{code}");
    }
    let mut unique = codes.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), 10);
    let mut browser = world.session_browser(user, 2);
    let body = json(&browser.get(&world, "/v1/two-factor"));
    assert_eq!(body["totp"], "active");
    assert_eq!(body["recovery_codes"], 10);
}

#[test]
fn tfa_8_confirm_sends_a_second_factor_changed_notice() {
    let world = World::new();
    let user = world.user(1);
    world.enrolled(user);
    let changes: Vec<SecondFactorChange> = world
        .messages()
        .into_iter()
        .filter_map(|message| match message {
            OutboundEmail::SecondFactorChanged(message) => Some(message.change),
            _ => None,
        })
        .collect();
    assert_eq!(changes, [SecondFactorChange::Added]);
}

#[test]
fn tfa_3_a_wrong_code_does_not_confirm_the_factor() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = world.session_browser(user, 1);
    let enrollment = json(&browser.post(&world, "/v1/two-factor/totp/enroll", "{}"));
    let good = world.code(enrollment["secret"].as_str().unwrap());
    let wrong = if good == "000000" { "000001" } else { "000000" };
    let body = serde_json::json!({"code": wrong}).to_string();
    let response = browser.post(&world, "/v1/two-factor/totp/confirm", &body);
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
    assert_eq!(
        json(&browser.get(&world, "/v1/two-factor"))["totp"],
        "pending"
    );
}

#[test]
fn tfa_3_a_pending_factor_expires_after_10_minutes() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = world.session_browser(user, 1);
    let enrollment = json(&browser.post(&world, "/v1/two-factor/totp/enroll", "{}"));
    world.advance(Duration::from_secs(10 * 60 + 1));
    // The session must stay fresh: a new browser has a new session.
    let mut browser = world.session_browser(user, 2);
    let body = serde_json::json!({"code": world.code(enrollment["secret"].as_str().unwrap())});
    let response = browser.post(&world, "/v1/two-factor/totp/confirm", &body.to_string());
    assert_eq!(problem(&response), (410, String::from("challenge_expired")));
}

#[test]
fn tfa_3_confirm_with_no_pending_factor_gives_not_found() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = world.session_browser(user, 1);
    let body = serde_json::json!({"code": "123456"}).to_string();
    let response = browser.post(&world, "/v1/two-factor/totp/confirm", &body);
    assert_eq!(problem(&response), (404, String::from("not_found")));
}

#[test]
fn tfa_3_enroll_with_an_active_factor_gives_already_exists() {
    let world = World::new();
    let user = world.user(1);
    world.enrolled(user);
    let mut browser = world.session_browser(user, 2);
    let response = browser.post(&world, "/v1/two-factor/totp/enroll", "{}");
    assert_eq!(problem(&response), (409, String::from("already_exists")));
    assert_eq!(
        json(&browser.get(&world, "/v1/two-factor"))["totp"],
        "active"
    );
}

#[test]
fn tfa_8_each_change_needs_a_fresh_session() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = world.session_browser(user, 1);
    world.advance(Duration::from_mins(16));
    for (method, path) in [
        (http::Method::POST, "/v1/two-factor/totp/enroll"),
        (http::Method::POST, "/v1/two-factor/totp/confirm"),
        (http::Method::DELETE, "/v1/two-factor/totp"),
        (http::Method::POST, "/v1/two-factor/recovery-codes"),
    ] {
        let response = browser.send(&world, method, path, r#"{"code":"123456"}"#);
        assert_eq!(
            problem(&response),
            (403, String::from("reauthentication_required")),
            "{path}"
        );
    }
    // The status needs only a session.
    assert_eq!(browser.get(&world, "/v1/two-factor").status(), 200);
}

#[test]
fn tfa_8_the_routes_need_a_session() {
    let world = World::new();
    let mut browser = world::Browser::default();
    let response = browser.get(&world, "/v1/two-factor");
    assert_eq!(problem(&response), (401, String::from("unauthenticated")));
}

#[test]
fn tfa_8_the_status_of_a_user_with_no_factor() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = world.session_browser(user, 1);
    let body = json(&browser.get(&world, "/v1/two-factor"));
    assert_eq!(
        body,
        // PKY-12 added the member `passkey`.
        serde_json::json!({"totp": null, "passkey": false, "recovery_codes": 0, "trusted_devices": []})
    );
}

#[test]
fn tfa_8_delete_removes_the_factor_and_the_codes_and_sends_a_notice() {
    let world = World::new();
    let user = world.user(1);
    world.enrolled(user);
    let mut browser = world.session_browser(user, 2);
    let response = browser.delete(&world, "/v1/two-factor/totp");
    assert_eq!(response.status(), 204, "{}", text(&response));
    let body = json(&browser.get(&world, "/v1/two-factor"));
    assert_eq!(
        body,
        // PKY-12 added the member `passkey`.
        serde_json::json!({"totp": null, "passkey": false, "recovery_codes": 0, "trusted_devices": []})
    );
    assert!(matches!(
        world.first_factor(user),
        SignInOutcome::Complete(_)
    ));
    let removed = world.messages().into_iter().any(|message| {
        matches!(
            message,
            OutboundEmail::SecondFactorChanged(ref changed)
                if changed.change == SecondFactorChange::Removed
        )
    });
    assert!(removed);
    let response = browser.delete(&world, "/v1/two-factor/totp");
    assert_eq!(problem(&response), (404, String::from("not_found")));
}

#[test]
fn tfa_4_a_new_set_replaces_the_old_set_and_sends_a_notice() {
    let world = World::new();
    let user = world.user(1);
    let (_, old) = world.enrolled(user);
    let mut browser = world.session_browser(user, 2);
    let response = browser.post(&world, "/v1/two-factor/recovery-codes", "{}");
    assert_eq!(response.status(), 200, "{}", text(&response));
    let new: Vec<String> = json(&response)["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|code| code.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(new.len(), 10);
    assert!(new.iter().all(|code| !old.contains(code)));
    let replaced = world.messages().into_iter().any(|message| {
        matches!(
            message,
            OutboundEmail::SecondFactorChanged(ref changed)
                if changed.change == SecondFactorChange::RecoveryCodesReplaced
        )
    });
    assert!(replaced);
    // An old code does not answer a challenge. A new code does.
    let (id, mut binding) = world.pending(user);
    let body = serde_json::json!({"method": "recovery_code", "code": old[0]});
    let response = world.verify(&mut binding, id, &body);
    assert_eq!(
        problem(&response),
        (401, String::from("invalid_credentials"))
    );
    let body = serde_json::json!({"method": "recovery_code", "code": new[0]});
    let response = world.verify(&mut binding, id, &body);
    assert_eq!(response.status(), 200, "{}", text(&response));
}

#[test]
fn tfa_4_a_new_set_with_no_active_factor_gives_not_found() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = world.session_browser(user, 1);
    let response = browser.post(&world, "/v1/two-factor/recovery-codes", "{}");
    assert_eq!(problem(&response), (404, String::from("not_found")));
}

#[test]
fn tfa_3_the_debug_form_of_an_enrollment_does_not_show_the_secret() {
    use pqauth_two_factor::SecretText;
    use pqauth_two_factor::manage::TotpEnrollment;
    use pqauth_types::Secret;

    let enrollment = TotpEnrollment {
        otpauth_uri: SecretText(Secret::new(String::from(
            "otpauth://totp/x?secret=ABCDEFGH",
        ))),
        secret: SecretText(Secret::new(String::from("ABCDEFGH"))),
    };
    assert!(!format!("{enrollment:?}").contains("ABCDEFGH"));
}

#[test]
fn tfa_3_a_new_enrollment_between_the_read_and_the_confirmation_stays_pending() {
    use pqauth_testkit::now_or_never;
    use pqauth_two_factor::store::{TotpStatus, TwoFactorStore as _};
    use world::double::Hooked;

    let double = std::sync::OnceLock::new();
    let world = World::with_store(
        |ports| {
            double
                .get_or_init(|| Hooked::new(ports.store.clone()))
                .clone()
        },
        |builder| builder,
    );
    let double = double.get().unwrap();
    let user = world.user(1);
    let mut browser = world.session_browser(user, 1);
    let first = json(&browser.post(&world, "/v1/two-factor/totp/enroll", "{}"));
    let first_row = now_or_never(double.inner.find_totp(user))
        .unwrap()
        .unwrap()
        .unwrap();
    browser.post(&world, "/v1/two-factor/totp/enroll", "{}");
    let second_row = now_or_never(double.inner.find_totp(user))
        .unwrap()
        .unwrap()
        .unwrap();
    // The confirmation reads the first enrollment. Then a new enrollment starts.
    assert!(
        now_or_never(double.inner.write_pending_totp(&first_row))
            .unwrap()
            .unwrap()
    );
    let replacement = second_row.clone();
    double.after_find(move |inner| {
        assert!(
            now_or_never(inner.write_pending_totp(&replacement))
                .unwrap()
                .unwrap()
        );
    });
    let code = world.code(first["secret"].as_str().unwrap());
    let body = serde_json::json!({"code": code}).to_string();
    let response = browser.post(&world, "/v1/two-factor/totp/confirm", &body);
    assert_ne!(response.status(), 200, "{}", text(&response));
    let stored = now_or_never(double.inner.find_totp(user))
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(stored.status, TotpStatus::Pending);
    assert_eq!(stored, second_row);
}

#[test]
fn ses_5_each_public_change_function_examines_the_fresh_session_itself() {
    use pqauth_core::{Caller, Cx};
    use pqauth_testkit::now_or_never;
    use pqauth_two_factor::SecretText;
    use pqauth_two_factor::TwoFactorConfig;
    use pqauth_two_factor::manage::{
        CodeInput, confirm_totp, delete_totp, enroll_totp, replace_recovery_codes,
    };
    use pqauth_types::Secret;

    let world = World::new();
    let user = world.user(1);
    let browser = world.session_browser(user, 1);
    world.advance(Duration::from_mins(16));
    let caller = Caller {
        credential: Some(Secret::new(browser.cookies[world::SESSION_COOKIE].clone())),
        ..Caller::default()
    };
    let cx = now_or_never(Cx::resolve(&world.auth, caller))
        .unwrap()
        .unwrap();
    assert!(cx.session().is_some());
    let store = &world.ports.store;
    let config = TwoFactorConfig::default();
    let code = || CodeInput {
        code: SecretText(Secret::new(String::from("123456"))),
    };
    let codes = [
        now_or_never(enroll_totp(&cx, &config, store))
            .unwrap()
            .map(|_| ()),
        now_or_never(confirm_totp(&cx, store, code()))
            .unwrap()
            .map(|_| ()),
        now_or_never(delete_totp(&cx, store)).unwrap().map(|_| ()),
        now_or_never(replace_recovery_codes(&cx, store))
            .unwrap()
            .map(|_| ()),
    ]
    .map(|result| result.unwrap_err().code());
    assert_eq!(codes, [pqauth_core::ErrorCode::ReauthenticationRequired; 4]);
}

#[test]
fn tfa_3_tfa_4_the_debug_form_of_each_secret_value_does_not_show_it() {
    use pqauth_testkit::now_or_never;
    use pqauth_two_factor::manage::{CodeInput, RecoveryCodes};
    use pqauth_two_factor::store::TwoFactorStore as _;
    use pqauth_two_factor::{SecretText, recovery, totp};
    use pqauth_types::Secret;

    let world = World::new();
    let user = world.user(1);
    let mut browser = world.session_browser(user, 1);
    let response = browser.post(&world, "/v1/two-factor/totp/enroll", "{}");
    let body = json(&response);
    let secret = body["secret"].as_str().unwrap().to_owned();
    let uri = body["otpauth_uri"].as_str().unwrap().to_owned();
    let code = world.code(&secret);
    let confirm = serde_json::json!({"code": code}).to_string();
    let response = browser.post(&world, "/v1/two-factor/totp/confirm", &confirm);
    let codes: Vec<String> = json(&response)["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|code| code.as_str().unwrap().to_owned())
        .collect();
    let key = base32::decode(&secret).unwrap();
    let stored = now_or_never(world.ports.store.find_totp(user))
        .unwrap()
        .unwrap()
        .unwrap();
    let forms = [
        format!("{stored:?}"),
        format!("{:?}", world.ports.store),
        format!(
            "{:?}",
            CodeInput {
                code: SecretText(Secret::new(code.clone())),
            }
        ),
        format!(
            "{:?}",
            RecoveryCodes {
                recovery_codes: codes
                    .iter()
                    .map(|code| SecretText(Secret::new(code.clone())))
                    .collect(),
            }
        ),
        format!("{:?}", SecretText(Secret::new(uri.clone()))),
        format!("{:?}", totp::code(&key, 1, totp::DIGITS).unwrap()),
        format!("{:?}", recovery::format(7)),
    ];
    // The raw reply of the feature holds the body of the response: the new recovery codes.
    let reply = {
        use pqauth_core::feature::{Feature as _, RawInput};
        use pqauth_core::operation::Operation as _;
        use pqauth_core::{Caller, Cx};
        use pqauth_two_factor::manage::ReplaceRecoveryCodes;
        use pqauth_two_factor::{TwoFactor, TwoFactorConfig};

        let token = browser.cookies[world::SESSION_COOKIE].clone();
        let caller = Caller {
            credential: Some(Secret::new(token)),
            ..Caller::default()
        };
        let cx = now_or_never(Cx::resolve(&world.auth, caller))
            .unwrap()
            .unwrap();
        let feature = TwoFactor::new(TwoFactorConfig::default(), world.ports.store.clone());
        let call = feature.call(&cx, ReplaceRecoveryCodes::ID, RawInput { body: b"{}" });
        now_or_never(call).unwrap().unwrap()
    };
    // The new codes are only in this reply. The codes of the first set are not in it.
    let replaced: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
    let new: Vec<&str> = replaced["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|code| code.as_str().unwrap())
        .collect();
    assert_eq!(new.len(), 10);
    let form = format!("{reply:?}");
    for code in new {
        assert!(!codes.iter().any(|old| old == code));
        assert!(!form.contains(code), "{form}");
    }
    let body = format!("{:?}", reply.body);
    assert!(body.len() > 100);
    let forms: Vec<String> = forms.into_iter().chain([format!("{reply:?}")]).collect();
    assert!(!forms[7].contains(&body[1..body.len() - 1]), "{}", forms[7]);
    let hidden = [
        secret.as_str(),
        uri.as_str(),
        code.as_str(),
        codes[0].as_str(),
    ];
    for form in &forms {
        for value in hidden {
            assert!(!form.contains(value), "{form}");
        }
    }
    assert!(
        !forms[5].chars().any(|c| c.is_ascii_digit()),
        "{}",
        forms[5]
    );
    assert!(forms[6].contains("REDACTED"), "{}", forms[6]);
}

#[test]
fn tfa_3_an_expired_pending_factor_does_not_show_in_the_status_and_cannot_be_confirmed() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = world.session_browser(user, 1);
    let enrollment = json(&browser.post(&world, "/v1/two-factor/totp/enroll", "{}"));
    world.advance(Duration::from_secs(10 * 60 - 1));
    assert_eq!(
        json(&browser.get(&world, "/v1/two-factor"))["totp"],
        "pending"
    );
    world.advance(Duration::from_secs(1));
    let status = json(&browser.get(&world, "/v1/two-factor"));
    assert_eq!(status["totp"], serde_json::Value::Null);
    // The session must stay fresh: a new browser has a new session.
    let mut browser = world.session_browser(user, 2);
    let body = serde_json::json!({"code": world.code(enrollment["secret"].as_str().unwrap())});
    let response = browser.post(&world, "/v1/two-factor/totp/confirm", &body.to_string());
    assert_eq!(problem(&response), (410, String::from("challenge_expired")));
    assert_eq!(
        json(&browser.get(&world, "/v1/two-factor"))["totp"],
        serde_json::Value::Null
    );
}

/// A world with an entropy double that can make the identifier of a notice fail.
fn failing_notice_world() -> (World, world::double::FailingEntropy) {
    let entropy = world::double::FailingEntropy::new();
    let port = entropy.clone();
    let world = World::with(move |builder| builder.entropy(port));
    (world, entropy)
}

fn notices(world: &World) -> usize {
    world
        .messages()
        .into_iter()
        .filter(|message| matches!(message, OutboundEmail::SecondFactorChanged(_)))
        .count()
}

#[test]
fn tfa_3_a_failed_notice_does_not_fail_a_stored_change() {
    let (world, entropy) = failing_notice_world();
    let user = world.user(1);
    let mut browser = world.session_browser(user, 1);
    let response = browser.post(&world, "/v1/two-factor/totp/enroll", "{}");
    let secret = json(&response)["secret"].as_str().unwrap().to_owned();
    // The confirmation makes 10 code identifiers, then the identifier of the notice.
    entropy.arm(11);
    let body = serde_json::json!({"code": world.code(&secret)}).to_string();
    let response = browser.post(&world, "/v1/two-factor/totp/confirm", &body);
    assert!(entropy.fired());
    assert_eq!(response.status(), 200, "{}", text(&response));
    assert_eq!(
        json(&response)["recovery_codes"].as_array().unwrap().len(),
        10
    );
    assert_eq!(
        json(&browser.get(&world, "/v1/two-factor"))["totp"],
        "active"
    );
    assert_eq!(notices(&world), 0);

    entropy.arm(11);
    let response = browser.post(&world, "/v1/two-factor/recovery-codes", "{}");
    assert!(entropy.fired());
    assert_eq!(response.status(), 200, "{}", text(&response));
    assert_eq!(
        json(&response)["recovery_codes"].as_array().unwrap().len(),
        10
    );
    assert_eq!(notices(&world), 0);

    entropy.arm(1);
    let response = browser.delete(&world, "/v1/two-factor/totp");
    assert!(entropy.fired());
    assert_eq!(response.status(), 204, "{}", text(&response));
    let status = json(&browser.get(&world, "/v1/two-factor"));
    assert_eq!(status["totp"], serde_json::Value::Null);
    assert_eq!(notices(&world), 0);
}

#[test]
fn tfa_7_wrong_confirmation_codes_do_not_use_the_attempt_counter_of_the_user() {
    let world = World::without_limits();
    let user = world.user(1);
    let mut browser = world.session_browser(user, 1);
    let enrollment = json(&browser.post(&world, "/v1/two-factor/totp/enroll", "{}"));
    let secret = enrollment["secret"].as_str().unwrap().to_owned();
    let good = world.code(&secret);
    let wrong = if good == "000000" { "000001" } else { "000000" };
    let body = serde_json::json!({"code": wrong}).to_string();
    for _ in 0..12 {
        let response = browser.post(&world, "/v1/two-factor/totp/confirm", &body);
        assert_eq!(
            problem(&response),
            (401, String::from("invalid_credentials"))
        );
    }
    let body = serde_json::json!({"code": good}).to_string();
    let response = browser.post(&world, "/v1/two-factor/totp/confirm", &body);
    assert_eq!(response.status(), 200, "{}", text(&response));
    world.advance(Duration::from_secs(30));
    let (challenge, mut pending) = world.pending(user);
    let answer = serde_json::json!({"method": "totp", "code": world.code(&secret)});
    let response = world.verify(&mut pending, challenge, &answer);
    assert_eq!(response.status(), 200, "{}", text(&response));
}
