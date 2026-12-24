//! The sign-in with a passkey through the HTTP kernel with the memory store (PKY-10).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use pqauth_codec::base64url;
use pqauth_core::challenge::ChallengePurpose;
use pqauth_core::events::{AuditEvent, EventKind, Outcome, PasskeyChange};
use pqauth_core::session::AuthMethod;
use pqauth_passkeys::UserVerification;
use pqauth_passkeys::store::PasskeyStore as _;
use pqauth_testkit::now_or_never;
use pqauth_types::UserId;
use serde_json::{Value, json};
use world::authenticator::{UP, UP_UV_BE};
use world::{Authenticator, World, user_handle};

const PASSKEY_COOKIE: &str = "__Host-pqauth.passkey";
const INVALID_CREDENTIALS: (u16, &str) = (401, "invalid_credentials");
const INVALID_TOKEN: (u16, &str) = (401, "invalid_token");
const WRONG_BROWSER: (u16, &str) = (403, "wrong_browser");

/// A world where the user 1 has the passkey of `authenticator`. Gives the user.
fn registered(world: &World, authenticator: &Authenticator) -> UserId {
    let ada = world.client(1);
    ada.register(world, authenticator);
    ada.user
}

/// The open sign-in challenges of the store.
fn open_challenges(world: &World) -> usize {
    let challenges = world.ports.store.challenges().into_iter();
    challenges
        .filter(|c| c.purpose == ChallengePurpose::PasskeySignIn)
        .filter(|c| c.consumed_at.is_none() && c.expires_at > world.now())
        .count()
}

/// The sign-in events of the world.
fn sign_in_events(world: &World) -> Vec<AuditEvent> {
    let mut events = world.events.events();
    events.retain(|event| event.kind == EventKind::SignIn);
    events
}

/// The count of the sessions of `user`.
fn sessions(world: &World, user: UserId) -> usize {
    world.ports.store.session_count(user)
}

#[test]
fn pky_10_the_options_have_the_values_of_the_record_and_a_strict_cookie() {
    let world = World::new();
    let options = world.sign_in_options();
    assert_eq!(options.answer.status, 200, "{:?}", options.answer.body);
    let body = &options.answer.body;
    let challenge = body["challenge"].as_str().unwrap();
    assert_eq!(base64url::decode(challenge).unwrap().len(), 32);
    assert_eq!(body["rpId"], "app.example");
    assert_eq!(body["timeout"], 300_000);
    assert_eq!(body["userVerification"], "preferred");
    assert_eq!(body["allowCredentials"], json!([]));
    let cookie = options
        .cookies
        .iter()
        .find(|c| c.starts_with(PASSKEY_COOKIE));
    assert_eq!(
        cookie.unwrap(),
        &format!(
            "{PASSKEY_COOKIE}={challenge}; Path=/; Max-Age=300; Secure; HttpOnly; SameSite=Strict"
        )
    );
    // The flow does not use the cookie of a pending sign-in.
    assert_eq!(options.cookies.len(), 1, "{:?}", options.cookies);
    let stored = world.ports.store.challenges();
    let stored = stored
        .iter()
        .find(|c| c.purpose == ChallengePurpose::PasskeySignIn);
    let stored = stored.unwrap();
    assert_eq!(stored.user_id, None);
    assert_eq!(stored.max_attempts, 1);
    assert_eq!(
        stored.expires_at.unix_micros() - stored.created_at.unix_micros(),
        300_000_000
    );
}

#[test]
fn pky_10_the_options_give_the_setting_for_user_verification() {
    let world = World::with(|config| config.user_verification = UserVerification::Required);
    let options = world.sign_in_options();
    assert_eq!(options.answer.body["userVerification"], "required");
}

#[test]
fn pky_10_a_passkey_with_user_verification_signs_in_at_assurance_2() {
    let world = World::new();
    let authenticator = Authenticator::new(1);
    let user = registered(&world, &authenticator);
    let before = sessions(&world, user);
    let reply = world.passkey_sign_in(&authenticator, user);
    assert_eq!(reply.answer.status, 200, "{:?}", reply.answer.body);
    let body = &reply.answer.body;
    assert_eq!(body["status"], "complete");
    assert_eq!(body["user"]["id"], user.to_string());
    assert_eq!(body["session"]["methods"], json!(["passkey"]));
    assert_eq!(body["session"]["assurance"], 2);
    assert!(reply.cookie("__Host-pqauth.session").is_some());
    // SES-11: the browser becomes known, with no confirmation.
    assert!(reply.cookie("__Host-pqauth.device").is_some());
    // The flow clears the passkey cookie.
    assert_eq!(reply.cookie(PASSKEY_COOKIE).as_deref(), Some(""));
    assert_eq!(sessions(&world, user), before + 1);
    let events = sign_in_events(&world);
    let last = events.last().unwrap();
    assert_eq!(last.outcome, Outcome::Success);
    assert_eq!(last.method, Some(AuthMethod::Passkey));
}

#[test]
fn pky_10_a_passkey_without_user_verification_signs_in_at_assurance_1() {
    let world = World::new();
    let mut authenticator = Authenticator::new(1);
    let user = registered(&world, &authenticator);
    authenticator.flags = UP;
    let reply = world.passkey_sign_in(&authenticator, user);
    assert_eq!(reply.answer.status, 200, "{:?}", reply.answer.body);
    assert_eq!(reply.answer.body["session"]["assurance"], 1);
}

#[test]
fn pky_10_the_setting_required_refuses_an_assertion_without_user_verification() {
    let world = World::with(|config| config.user_verification = UserVerification::Required);
    let mut authenticator = Authenticator::new(1);
    let user = registered(&world, &authenticator);
    authenticator.flags = UP;
    let reply = world.passkey_sign_in(&authenticator, user);
    assert_eq!(reply.answer.code(), (422, "validation_failed"));
}

#[test]
fn pky_10_the_use_of_the_passkey_is_recorded() {
    let world = World::new();
    let mut authenticator = Authenticator::new(1);
    let user = registered(&world, &authenticator);
    authenticator.count = 7;
    authenticator.flags = UP_UV_BE | 0x10;
    world.advance(60);
    let reply = world.passkey_sign_in(&authenticator, user);
    assert_eq!(reply.answer.status, 200, "{:?}", reply.answer.body);
    let stored = world.stored(user);
    assert_eq!(stored[0].sign_count, 7);
    assert!(stored[0].backed_up);
    assert_eq!(stored[0].last_used_at, Some(world.now()));
}

#[test]
fn pky_10_a_missing_or_different_cookie_gives_wrong_browser_and_the_challenge_stays_open() {
    let world = World::new();
    let authenticator = Authenticator::new(1);
    let user = registered(&world, &authenticator);
    let options = world.sign_in_options();
    let cookie = options.cookie(PASSKEY_COOKIE).unwrap();
    let credential = authenticator.get(&options.answer.body, Some(&user_handle(user)));
    let other = world.sign_in_options().cookie(PASSKEY_COOKIE).unwrap();
    for sent in [None, Some(other.as_str())] {
        let reply = world.sign_in_verify(&credential, sent);
        assert_eq!(reply.answer.code(), WRONG_BROWSER, "{sent:?}");
    }
    assert_eq!(open_challenges(&world), 2);
    let reply = world.sign_in_verify(&credential, Some(&cookie));
    assert_eq!(reply.answer.status, 200, "{:?}", reply.answer.body);
}

#[test]
fn pky_10_a_client_with_the_body_transport_gets_no_cookie_and_sends_none() {
    let world = World::new();
    let authenticator = Authenticator::new(1);
    let user = registered(&world, &authenticator);
    let body = json!({"token_transport": "body"});
    let options = world.native("/v1/sign-in/passkey/options", &body);
    assert_eq!(options.answer.status, 200, "{:?}", options.answer.body);
    assert!(options.cookies.is_empty(), "{:?}", options.cookies);
    let credential = authenticator.get(&options.answer.body, Some(&user_handle(user)));
    let body = json!({"credential": credential, "token_transport": "body"});
    let reply = world.native("/v1/sign-in/passkey/verify", &body);
    assert_eq!(reply.answer.status, 200, "{:?}", reply.answer.body);
    assert!(reply.answer.body["session_token"].is_string());
    assert!(reply.cookies.is_empty(), "{:?}", reply.cookies);
}

#[test]
fn pky_10_an_options_request_does_not_end_a_different_challenge() {
    let world = World::new();
    let authenticator = Authenticator::new(1);
    let user = registered(&world, &authenticator);
    let options = world.sign_in_options();
    let cookie = options.cookie(PASSKEY_COOKIE).unwrap();
    world.sign_in_options();
    let credential = authenticator.get(&options.answer.body, Some(&user_handle(user)));
    let reply = world.sign_in_verify(&credential, Some(&cookie));
    assert_eq!(reply.answer.status, 200, "{:?}", reply.answer.body);
}

#[test]
fn pky_10_an_unknown_or_used_or_expired_challenge_gives_invalid_token() {
    let world = World::new();
    let authenticator = Authenticator::new(1);
    let user = registered(&world, &authenticator);
    let handle = user_handle(user);
    let unknown = json!({"challenge": base64url::encode(&[7; 32])});
    let credential = authenticator.get(&unknown, Some(&handle));
    let reply = world.sign_in_verify(&credential, Some(&base64url::encode(&[7; 32])));
    assert_eq!(reply.answer.code(), INVALID_TOKEN);

    let options = world.sign_in_options();
    let cookie = options.cookie(PASSKEY_COOKIE).unwrap();
    let credential = authenticator.get(&options.answer.body, Some(&handle));
    let first = world.sign_in_verify(&credential, Some(&cookie));
    assert_eq!(first.answer.status, 200, "{:?}", first.answer.body);
    let again = world.sign_in_verify(&credential, Some(&cookie));
    assert_eq!(again.answer.code(), INVALID_TOKEN);

    let options = world.sign_in_options();
    let cookie = options.cookie(PASSKEY_COOKIE).unwrap();
    let credential = authenticator.get(&options.answer.body, Some(&handle));
    world.advance(300);
    let late = world.sign_in_verify(&credential, Some(&cookie));
    assert_eq!(late.answer.code(), INVALID_TOKEN);
}

#[test]
fn pky_10_the_challenge_expires_between_the_checks_and_the_claim() {
    let world = World::new();
    let authenticator = Authenticator::new(1);
    let user = registered(&world, &authenticator);
    let options = world.sign_in_options();
    let cookie = options.cookie(PASSKEY_COOKIE).unwrap();
    world.advance(299);
    let clock = world.ports.clock.clone();
    world.hooks.after_find_challenge(move || {
        clock.advance(core::time::Duration::from_secs(2));
    });
    let credential = authenticator.get(&options.answer.body, Some(&user_handle(user)));
    let reply = world.sign_in_verify(&credential, Some(&cookie));
    assert_eq!(reply.answer.code(), INVALID_TOKEN);
    assert_eq!(world.stored(user)[0].last_used_at, None);
}

#[test]
fn pky_10_each_failed_check_of_the_credential_gives_invalid_credentials() {
    let world = World::new();
    let authenticator = Authenticator::new(1);
    let user = registered(&world, &authenticator);
    let other = world.client(2).user;
    let unknown = Authenticator::new(9);
    let mut wrong_key = Authenticator::new(8);
    wrong_key.credential_id = authenticator.credential_id.clone();
    let cases: [(&Authenticator, Option<String>, Option<UserId>); 5] = [
        (&unknown, Some(user_handle(user)), None),
        (&authenticator, Some(user_handle(other)), Some(user)),
        (&authenticator, None, Some(user)),
        (
            &authenticator,
            Some(base64url::encode(&[1; 16])),
            Some(user),
        ),
        (&wrong_key, Some(user_handle(user)), Some(user)),
    ];
    for (n, (signer, handle, subject)) in cases.into_iter().enumerate() {
        let options = world.sign_in_options();
        let cookie = options.cookie(PASSKEY_COOKIE).unwrap();
        let credential = signer.get(&options.answer.body, handle.as_deref());
        let reply = world.sign_in_verify(&credential, Some(&cookie));
        assert_eq!(reply.answer.code(), INVALID_CREDENTIALS, "case {n}");
        assert_eq!(reply.answer.body.get("detail"), None, "case {n}");
        let event = sign_in_events(&world).pop().unwrap();
        assert_eq!(event.outcome, Outcome::Failure, "case {n}");
        assert_eq!(event.method, Some(AuthMethod::Passkey), "case {n}");
        assert_eq!(event.subject, subject.map(Into::into), "case {n}");
        // The challenge stays open: a failed check does not claim it.
        assert_eq!(open_challenges(&world), 1 + n, "case {n}");
    }
    assert_eq!(world.stored(user)[0].last_used_at, None);
}

#[test]
fn pky_10_a_deleted_user_gives_invalid_credentials() {
    let world = World::new();
    let authenticator = Authenticator::new(1);
    let user = registered(&world, &authenticator);
    world.ports.store.soft_delete_user(user);
    let reply = world.passkey_sign_in(&authenticator, user);
    assert_eq!(reply.answer.code(), INVALID_CREDENTIALS);
}

#[test]
fn pky_10_a_counter_that_goes_backward_emits_the_event_and_fails_by_default() {
    let world = World::new();
    let mut authenticator = Authenticator::new(1);
    authenticator.count = 5;
    let user = registered(&world, &authenticator);
    let passkey = world.stored(user)[0].clone();
    authenticator.count = 4;
    let reply = world.passkey_sign_in(&authenticator, user);
    assert_eq!(reply.answer.code(), INVALID_CREDENTIALS);
    let change = PasskeyChange {
        passkey_id: passkey.id,
        algorithm: -49,
    };
    let events = world.passkey_events();
    let event = events.last().unwrap();
    assert_eq!(event.kind, EventKind::PasskeyCloneSuspected(change));
    assert_eq!(event.subject, Some(user.into()));
    let json = serde_json::to_value(&event.kind).unwrap();
    assert_eq!(
        json,
        json!({"passkey_clone_suspected": {"passkey_id": passkey.id, "algorithm": -49}})
    );
    let failed = sign_in_events(&world).pop().unwrap();
    assert_eq!(failed.outcome, Outcome::Failure);
    assert_eq!(failed.subject, Some(user.into()));
    assert_eq!(world.stored(user)[0].sign_count, 5);
}

#[test]
fn pky_10_with_the_setting_a_counter_that_goes_backward_signs_in_and_keeps_the_counter() {
    let world = World::with(|config| config.permit_backward_counter = true);
    let mut authenticator = Authenticator::new(1);
    authenticator.count = 5;
    let user = registered(&world, &authenticator);
    authenticator.count = 5;
    let reply = world.passkey_sign_in(&authenticator, user);
    assert_eq!(reply.answer.status, 200, "{:?}", reply.answer.body);
    let events = world.passkey_events();
    let kind = &events.last().unwrap().kind;
    assert!(
        matches!(kind, EventKind::PasskeyCloneSuspected(_)),
        "{kind:?}"
    );
    assert_eq!(world.stored(user)[0].sign_count, 5);
}

/// The flags UP, UV, BE and BS: the passkey is backed up now.
const BACKED_UP: u8 = UP_UV_BE | 0x10;

#[test]
fn pky_10_with_the_setting_a_backward_counter_records_the_time_and_the_backed_up_flag() {
    let world = World::with(|config| config.permit_backward_counter = true);
    let mut authenticator = Authenticator::new(1);
    authenticator.count = 5;
    let user = registered(&world, &authenticator);
    world.advance(60);
    authenticator.flags = BACKED_UP;
    let reply = world.passkey_sign_in(&authenticator, user);
    assert_eq!(reply.answer.status, 200, "{:?}", reply.answer.body);
    let stored = &world.stored(user)[0];
    assert_eq!(stored.sign_count, 5);
    assert_eq!(stored.last_used_at, Some(world.now()));
    assert!(stored.backed_up);
}

/// A use at the same time with the same counter wins the record. With the setting, the sign-in
/// continues, and it still records its time and its backed-up flag (PKY-4).
#[test]
fn pky_10_with_the_setting_a_use_at_the_same_time_still_records_the_time_and_the_flag() {
    let world = World::with(|config| config.permit_backward_counter = true);
    let mut authenticator = Authenticator::new(1);
    authenticator.count = 5;
    let user = registered(&world, &authenticator);
    world.advance(60);
    let id = world.stored(user)[0].id;
    let (store, at) = (world.ports.store.clone(), world.now());
    world.hooks.before_use(move || {
        let other = now_or_never(store.record_passkey_use(id, 6, false, at));
        assert_eq!(
            other.unwrap(),
            Ok(pqauth_passkeys::store::PasskeyUse::Accepted)
        );
    });
    authenticator.count = 6;
    authenticator.flags = BACKED_UP;
    let reply = world.passkey_sign_in(&authenticator, user);
    assert_eq!(reply.answer.status, 200, "{:?}", reply.answer.body);
    let stored = &world.stored(user)[0];
    assert_eq!(stored.sign_count, 6);
    assert_eq!(stored.last_used_at, Some(at));
    assert!(stored.backed_up);
}

#[test]
fn pky_10_with_the_setting_a_backward_counter_of_a_deleted_passkey_gives_no_session() {
    let world = World::with(|config| config.permit_backward_counter = true);
    let mut authenticator = Authenticator::new(1);
    authenticator.count = 5;
    let user = registered(&world, &authenticator);
    let before = sessions(&world, user);
    let id = world.stored(user)[0].id;
    let store = world.ports.store.clone();
    world.hooks.before_use(move || {
        let deleted = now_or_never(store.delete_passkey(user, id)).unwrap();
        assert_eq!(deleted, Ok(true));
    });
    let reply = world.passkey_sign_in(&authenticator, user);
    assert_eq!(reply.answer.code(), INVALID_CREDENTIALS);
    assert_eq!(sessions(&world, user), before);
}

#[test]
fn pky_10_a_passkey_deleted_before_the_session_write_gives_no_session() {
    let world = World::new();
    let authenticator = Authenticator::new(1);
    let user = registered(&world, &authenticator);
    let before = sessions(&world, user);
    let id = world.stored(user)[0].id;
    let store = world.ports.store.clone();
    world.hooks.after_use(move || {
        now_or_never(store.delete_passkey(user, id))
            .unwrap()
            .unwrap();
    });
    let reply = world.passkey_sign_in(&authenticator, user);
    assert_eq!(reply.answer.code(), INVALID_CREDENTIALS);
    assert_eq!(sessions(&world, user), before);
}

/// Gives the assertion of `authenticator` for new options, with a wrong signature.
fn with_wrong_signature(
    world: &World,
    authenticator: &Authenticator,
    user: UserId,
) -> (Value, String) {
    let options = world.sign_in_options();
    let cookie = options.cookie(PASSKEY_COOKIE).unwrap();
    let mut credential = authenticator.get(&options.answer.body, Some(&user_handle(user)));
    credential["response"]["signature"] = json!(base64url::encode(&[0; 3309]));
    (credential, cookie)
}

#[test]
fn pky_10_a_wrong_signature_does_not_claim_the_challenge_and_records_no_use() {
    let world = World::new();
    let authenticator = Authenticator::new(1);
    let user = registered(&world, &authenticator);
    let (credential, cookie) = with_wrong_signature(&world, &authenticator, user);
    let reply = world.sign_in_verify(&credential, Some(&cookie));
    assert_eq!(reply.answer.code(), INVALID_CREDENTIALS);
    assert_eq!(open_challenges(&world), 1);
    assert_eq!(world.stored(user)[0].last_used_at, None);
}

const LAST: (u16, &str) = (409, "last_sign_in_method");

#[test]
fn pky_10_the_sign_in_methods_count_the_ml_dsa_passkeys() {
    let world = World::new();
    let ada = world.client(1);
    let methods = ada.send(
        &world,
        http::Method::GET,
        "/v1/user/sign-in-methods",
        &json!({}),
    );
    assert_eq!(methods.body["passkeys"], 0, "{:?}", methods.body);
    ada.register(&world, &Authenticator::new(1));
    ada.register(&world, &Authenticator::new(2));
    let methods = ada.send(
        &world,
        http::Method::GET,
        "/v1/user/sign-in-methods",
        &json!({}),
    );
    assert_eq!(methods.body["passkeys"], 2, "{:?}", methods.body);
}

#[test]
fn pky_10_oac_5_the_last_passkey_is_the_last_sign_in_method() {
    let world = World::passkeys_only();
    let ada = world.client(1);
    let first = ada.register(&world, &Authenticator::new(1));
    let first = first["id"].as_str().unwrap();
    assert_eq!(ada.delete(&world, first).code(), LAST);
    assert_eq!(world.stored(ada.user).len(), 1);
    let second = ada.register(&world, &Authenticator::new(2));
    let second = second["id"].as_str().unwrap();
    // The class `send` permits three requests in a minute (ARC-7).
    world.advance(60);
    let answer = ada.delete(&world, first);
    assert_eq!(answer.status, 204, "{:?}", answer.body);
    assert_eq!(ada.delete(&world, second).code(), LAST);
    assert_eq!(world.stored(ada.user).len(), 1);
    // No event and no notice for a refused deletion.
    let deleted = world.passkey_events();
    let deleted = deleted
        .iter()
        .filter(|e| matches!(e.kind, EventKind::PasskeyDeleted(_)));
    assert_eq!(deleted.count(), 1);
}

#[test]
fn pky_10_a_user_with_a_different_sign_in_method_can_delete_the_last_passkey() {
    let world = World::new();
    let ada = world.client(1);
    let passkey = ada.register(&world, &Authenticator::new(1));
    let answer = ada.delete(&world, passkey["id"].as_str().unwrap());
    assert_eq!(answer.status, 204, "{:?}", answer.body);
    assert_eq!(world.stored(ada.user).len(), 0);
}

#[test]
fn pky_10_api_9_the_capabilities_name_the_passkey_as_a_sign_in_method() {
    let world = World::new();
    let document = pqauth_core::deployment::capabilities(&world.auth);
    assert_eq!(document.sign_in_methods, ["passkey"]);
}
