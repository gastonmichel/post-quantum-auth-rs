//! The server-side functions for the factors of a user: the removal by the application
//! (TFA-4) and the import of a TOTP secret (TFA-3).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use pqauth_core::events::{Actor, EventKind, Outcome};
use pqauth_core::mail::{OutboundEmail, SecondFactorChange};
use pqauth_core::sign_in::SignInOutcome;
use pqauth_core::user::User;
use pqauth_core::{AuthError, ErrorCode};
use pqauth_testkit::{MemoryEventSink, fixtures, now_or_never};
use pqauth_two_factor::manage::RecoveryCodes;
use pqauth_two_factor::store::{TotpAlgorithm, TwoFactorStore as _};
use pqauth_two_factor::{ImportedTotp, TotpImport as _, base32};
use pqauth_types::{Secret, UserId};
use world::{World, json, text};

fn remove(world: &World, user: UserId) -> Result<(), AuthError> {
    now_or_never(world.auth.users().remove_factors(user)).unwrap()
}

fn recorded() -> (World, MemoryEventSink) {
    let sink = MemoryEventSink::new();
    let world = World::with(|builder| builder.event_sink(sink.clone()));
    (world, sink)
}

/// Gives the actor and the outcome of each event `SecondFactorRemoved` of `user`.
fn removals(sink: &MemoryEventSink, user: UserId) -> Vec<(Actor, Outcome)> {
    sink.events()
        .into_iter()
        .filter(|e| e.kind == EventKind::SecondFactorRemoved && e.subject == Some(user.into()))
        .map(|e| (e.actor, e.outcome))
        .collect()
}

#[test]
fn tfa_4_remove_factors_removes_totp_and_the_recovery_codes() {
    let world = World::new();
    let user = world.user(1);
    world.enrolled(user);
    let mut session = world.session_browser(user, 1);
    remove(&world, user).unwrap();
    // The session of the user stays.
    let status = json(&session.get(&world, "/v1/two-factor"));
    assert_eq!(status["totp"], serde_json::Value::Null);
    assert_eq!(status["recovery_codes"], 0);
    assert!(matches!(
        world.first_factor(user),
        SignInOutcome::Complete(_)
    ));
}

#[test]
fn tfa_4_remove_factors_emits_an_audit_event_and_sends_a_notice() {
    let (world, sink) = recorded();
    let user = world.user(1);
    world.enrolled(user);
    let sent = world.messages().len();
    remove(&world, user).unwrap();
    assert_eq!(removals(&sink, user), [(Actor::System, Outcome::Success)]);
    let messages = world.messages();
    let [OutboundEmail::SecondFactorChanged(message)] = &messages[sent..] else {
        panic!("the removal did not send one notice: {messages:?}");
    };
    assert_eq!(message.to.as_str(), "user1@example.com");
    assert_eq!(message.change, SecondFactorChange::Removed);
    assert_eq!(message.occurred_at, world.now());
}

#[test]
fn tfa_4_remove_factors_ends_the_pending_second_factor_challenge() {
    let world = World::new();
    let user = world.user(1);
    let (secret, _) = world.enrolled(user);
    let (id, mut browser) = world.pending(user);
    remove(&world, user).unwrap();
    let body = serde_json::json!({"method": "totp", "code": world.code(&secret)});
    let response = world.verify(&mut browser, id, &body);
    assert_eq!(
        json(&response)["code"],
        "challenge_consumed",
        "{}",
        text(&response)
    );
}

#[test]
fn tfa_4_remove_factors_during_an_answer_keeps_no_session_of_the_old_factor() {
    use world::double::Hooked;

    let double = std::cell::OnceCell::new();
    let world = World::with_store(
        |ports| {
            double
                .get_or_init(|| Hooked::new(ports.store.clone()))
                .clone()
        },
        |builder| builder,
    );
    let user = world.user(1);
    let (_, codes) = world.enrolled(user);
    let (id, mut browser) = world.pending(user);
    let sessions = world.ports.store.session_count(user);
    // The removal runs after the verifier accepted the recovery code.
    let at = world.now();
    double.get().unwrap().after_use(move |store| {
        assert_eq!(
            now_or_never(store.remove_factors(user, at)).unwrap(),
            Ok(true)
        );
    });
    let body = serde_json::json!({"method": "recovery_code", "code": codes[0]});
    let response = world.verify(&mut browser, id, &body);
    assert_eq!(json(&response)["code"], "challenge_consumed");
    assert_eq!(world.ports.store.session_count(user), sessions);
}

#[test]
fn tfa_4_remove_factors_of_an_unknown_a_deleted_or_a_bare_user_gives_not_found() {
    let (world, sink) = recorded();
    let deleted = world.user(1);
    world.enrolled(deleted);
    let bare = world.user(2);
    now_or_never(world.auth.store().delete_user(deleted, world.now()))
        .unwrap()
        .unwrap();
    let sent = world.messages().len();
    for user in [fixtures::user_id(9), deleted, bare] {
        let error = remove(&world, user).unwrap_err();
        assert_eq!(error.code(), ErrorCode::NotFound);
        assert_eq!(removals(&sink, user), []);
    }
    assert_eq!(world.messages().len(), sent);
}

#[test]
fn tfa_4_remove_factors_of_a_user_with_no_verified_address_sends_no_notice() {
    let (world, sink) = recorded();
    let user = world.user(1);
    world.enrolled(user);
    let sent = world.messages().len();
    world.ports.store.insert_user(User {
        id: user,
        email: None,
        email_verified_at: None,
        name: None,
    });
    remove(&world, user).unwrap();
    assert_eq!(removals(&sink, user).len(), 1);
    assert_eq!(world.messages().len(), sent);
}

/// A secret of a different system, with the length of most authenticator secrets.
const SECRET: [u8; 20] = *b"12345678901234567890";

fn secret(bytes: &[u8]) -> ImportedTotp {
    ImportedTotp {
        secret: Secret::new(bytes.to_vec()),
        algorithm: TotpAlgorithm::Sha256,
        digits: 6,
        period_seconds: 30,
    }
}

fn import(world: &World, user: UserId, factor: ImportedTotp) -> Result<RecoveryCodes, ErrorCode> {
    now_or_never(world.auth.import_totp(user, factor))
        .unwrap()
        .map_err(|error| error.code())
}

#[test]
fn tfa_3_an_imported_secret_is_active_and_answers_the_challenge() {
    let world = World::new();
    let user = world.user(1);
    import(&world, user, secret(&SECRET)).unwrap();
    let mut session = world.session_browser(user, 1);
    let status = json(&session.get(&world, "/v1/two-factor"));
    assert_eq!(status["totp"], "active");
    assert_eq!(status["recovery_codes"], 10);
    let (id, mut browser) = world.pending(user);
    let code = world.code(&base32::encode(&SECRET));
    let body = serde_json::json!({"method": "totp", "code": code});
    let response = world.verify(&mut browser, id, &body);
    assert_eq!(response.status(), 200, "{}", text(&response));
    assert_eq!(json(&response)["session"]["assurance"], 2);
}

#[test]
fn tfa_3_tfa_4_an_import_gives_new_recovery_codes() {
    let world = World::new();
    let user = world.user(1);
    let codes = import(&world, user, secret(&SECRET)).unwrap();
    assert_eq!(codes.recovery_codes.len(), 10);
    let (id, mut browser) = world.pending(user);
    let code = codes.recovery_codes[3].0.expose_secret();
    let body = serde_json::json!({"method": "recovery_code", "code": code});
    assert_eq!(world.verify(&mut browser, id, &body).status(), 200);
}

#[test]
fn tfa_3_cry_6_the_store_holds_the_imported_secret_sealed() {
    let world = World::new();
    let user = world.user(1);
    import(&world, user, secret(&SECRET)).unwrap();
    let stored = now_or_never(world.ports.store.find_totp(user))
        .unwrap()
        .unwrap()
        .unwrap();
    let blob = stored.secret.as_bytes();
    assert!(!blob.windows(SECRET.len()).any(|part| part == SECRET));
    assert_eq!(stored.confirmed_at, Some(world.now()));
}

#[test]
fn tfa_3_an_import_accepts_only_six_digits_30_seconds_and_a_secret_of_16_bytes() {
    let world = World::new();
    let user = world.user(1);
    let wrong = [
        ImportedTotp {
            digits: 8,
            ..secret(&SECRET)
        },
        ImportedTotp {
            period_seconds: 60,
            ..secret(&SECRET)
        },
        secret(&SECRET[..15]),
        secret(&[]),
    ];
    for factor in wrong {
        assert_eq!(
            import(&world, user, factor).unwrap_err(),
            ErrorCode::ValidationFailed
        );
    }
    assert!(matches!(
        world.first_factor(user),
        SignInOutcome::Complete(_)
    ));
    import(&world, user, secret(&SECRET[..16])).unwrap();
    import(&world, world.user(2), secret(&[7; 64])).unwrap();
}

#[test]
fn tfa_3_an_import_refuses_a_user_with_an_active_factor_and_replaces_a_pending_one() {
    let world = World::new();
    let user = world.user(1);
    let (old, _) = world.enrolled(user);
    let error = import(&world, user, secret(&SECRET)).unwrap_err();
    assert_eq!(error, ErrorCode::AlreadyExists);
    let (id, mut browser) = world.pending(user);
    let body = serde_json::json!({"method": "totp", "code": world.code(&old)});
    assert_eq!(world.verify(&mut browser, id, &body).status(), 200);

    let pending = world.user(2);
    let mut session = world.session_browser(pending, 1);
    let started = session.post(&world, "/v1/two-factor/totp/enroll", "{}");
    assert_eq!(started.status(), 200);
    import(&world, pending, secret(&SECRET)).unwrap();
    let status = json(&session.get(&world, "/v1/two-factor"));
    assert_eq!(status["totp"], "active");
}

#[test]
fn tfa_3_an_import_for_an_unknown_or_a_deleted_user_gives_not_found() {
    let world = World::new();
    let deleted = world.user(1);
    now_or_never(world.auth.users().delete(deleted))
        .unwrap()
        .unwrap();
    for user in [deleted, fixtures::user_id(9)] {
        assert_eq!(
            import(&world, user, secret(&SECRET)).unwrap_err(),
            ErrorCode::NotFound
        );
    }
}

#[test]
fn tfa_3_tfa_8_an_import_sends_a_notice() {
    let world = World::new();
    let user = world.user(1);
    import(&world, user, secret(&SECRET)).unwrap();
    let messages = world.messages();
    let [OutboundEmail::SecondFactorChanged(message)] = messages.as_slice() else {
        panic!("the import did not send one notice: {messages:?}");
    };
    assert_eq!(message.change, SecondFactorChange::Added);
}

#[test]
fn tfa_3_pol_8_the_debug_form_of_an_import_does_not_show_the_secret() {
    let text = format!("{:?}", secret(b"a-secret-of-a-user"));
    assert!(text.contains("REDACTED"), "{text}");
    assert!(!text.contains("97, 45"), "{text}");
}

#[test]
fn tfa_3_an_import_with_no_two_factor_feature_is_not_a_success() {
    let ports = pqauth_testkit::TestPorts::new();
    let auth = pqauth_testkit::builder(&ports).unwrap().build().unwrap();
    let error = now_or_never(auth.import_totp(fixtures::user_id(1), secret(&SECRET)))
        .unwrap()
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::Unavailable);
}

#[test]
fn tfa_3_no_route_imports_a_secret() {
    let world = World::new();
    let routes = world.auth.routes().map(|route| route.operation.as_str());
    let imports: Vec<_> = routes.filter(|name| name.contains("import")).collect();
    assert!(imports.is_empty(), "{imports:?}");
}
