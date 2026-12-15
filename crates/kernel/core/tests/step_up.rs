//! The scenarios of the token change, the step-up, the methods and the revocation
//! (SES-3, SES-4, SES-5, SES-6).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;
use std::sync::Arc;

use pqauth_core::contracts::{Authenticated, FactorKind, KernelEvent};
use pqauth_core::feature::RawInput;
use pqauth_core::operation::{Reply, SessionEffect};
use pqauth_core::route::Requirement;
use pqauth_core::session::{AuthMethod, SessionStore as _, Strength};
use pqauth_core::sessions::{
    ReauthenticateInput, RevokeSessionsInput, find_session, get_session, list_sessions,
    prepare_step_up, reauthenticate, require, revoke_session, revoke_sessions, rotate_token,
    sign_out, step_up, step_up_reply, step_up_session,
};
use pqauth_core::sign_in::SignInOutcome;
use pqauth_core::{Caller, ErrorCode};
use pqauth_testkit::now_or_never;
use world::{EmailCodeFactor, EventLog, GOOD_CODE, Listening, TwoFactor, World, caller_with_token};

const MINUTE: Duration = Duration::from_mins(1);

fn issued_token<T>(reply: &Reply<T>) -> String {
    let SessionEffect::Issue(issued) = &reply.effects.session else {
        panic!("the reply does not issue a session");
    };
    issued.token.expose_secret().to_owned()
}

fn totp_step_up(world: &World, token: &str, code: &[u8]) -> Result<String, ErrorCode> {
    let cx = world.cx_with_token(token);
    let input = ReauthenticateInput {
        method: FactorKind::Totp,
    };
    now_or_never(reauthenticate(&cx, &input, RawInput { body: code }))
        .unwrap()
        .map(|reply| issued_token(&reply))
        .map_err(|error| error.code())
}

#[test]
fn ses_3_a_rotation_gives_a_new_token_and_the_old_token_stops_at_once() {
    let world = World::new();
    let user = world.user(1);
    let issued = world.sign_in(user);
    let old = issued.token.expose_secret().to_owned();
    let cx = world.cx_with_token(&old);
    let rotated = now_or_never(rotate_token(&cx)).unwrap().unwrap();
    let new = rotated.token.expose_secret().to_owned();
    assert_ne!(new, old);
    assert_eq!(rotated.id, issued.id);
    assert!(world.cx_with_token(&old).session().is_none());
    assert_eq!(
        world.cx_with_token(&new).session().unwrap().session.id,
        issued.id
    );
}

#[test]
fn ses_3_token_replay_a_rotated_token_cannot_rotate_again() {
    let world = World::new();
    let issued = world.sign_in(world.user(1));
    let old = issued.token.expose_secret().to_owned();
    let first = world.cx_with_token(&old);
    let second = world.cx_with_token(&old);
    now_or_never(rotate_token(&first)).unwrap().unwrap();
    let error = now_or_never(rotate_token(&second)).unwrap().unwrap_err();
    assert_eq!(error.code(), ErrorCode::Unauthenticated);
}

#[test]
fn ses_3_session_fixation_a_step_up_rotates_the_token() {
    let world = World::with(|builder| builder.feature(TwoFactor));
    let user = world.user(1);
    let old = world.signed_in_with_factor(user);
    let new = totp_step_up(&world, &old, GOOD_CODE).unwrap();
    assert_ne!(new, old);
    assert!(world.cx_with_token(&old).session().is_none());
    assert!(world.cx_with_token(&new).session().is_some());
}

#[test]
fn ses_4_a_session_records_its_methods_their_strength_and_the_assurance() {
    let world = World::with(|builder| builder.feature(TwoFactor));
    let user = world.user(1);
    let token = world.signed_in_with_factor(user);
    let cx = world.cx_with_token(&token);
    let session = &cx.session().unwrap().session;
    assert_eq!(session.assurance, 2);
    assert!(!session.classical);
    let methods = world.ports.store.session_methods(session.id);
    let names: Vec<AuthMethod> = methods.iter().map(|m| m.method).collect();
    assert_eq!(names, [AuthMethod::EmailLink, AuthMethod::Totp]);
    assert!(methods.iter().all(|m| m.strength == Strength::Symmetric));
}

#[test]
fn ses_4_an_email_link_and_an_email_code_together_give_assurance_1() {
    use pqauth_core::sign_in::{VerifyChallengeInput, verify_challenge};

    let world = World::with(|builder| builder.feature(EmailCodeFactor));
    let user = world.user(1);
    let (id, binding, _) = world::pending_challenge(&world, user);
    let cx = world.cx(world::caller_with_binding(&binding));
    let input = VerifyChallengeInput {
        method: FactorKind::EmailCode,
        token: None,
        trust_device: false,
    };
    let reply = now_or_never(verify_challenge(
        &cx,
        id,
        &input,
        RawInput { body: GOOD_CODE },
    ))
    .unwrap()
    .unwrap();
    let token = issued_token(&reply);
    let cx = world.cx_with_token(&token);
    let session = &cx.session().unwrap().session;
    assert_eq!(session.assurance, 1);
    assert_eq!(session.fresh_assurance, 1);
}

#[test]
fn ses_4_a_session_with_one_classical_method_is_marked_classical() {
    let world = World::new();
    let user = world.user(1);
    let attempt = Authenticated::new(user).method(AuthMethod::Provider, Strength::Classical);
    let Ok(SignInOutcome::Complete(issued)) = world.complete(&world.cx(Caller::default()), attempt)
    else {
        panic!("the sign-in did not complete");
    };
    let cx = world.cx_with_token(issued.token.expose_secret());
    let session = &cx.session().unwrap().session;
    assert!(session.classical);
    assert_eq!(session.assurance, 1);
}

#[test]
fn ses_5_a_fresh_session_route_needs_a_proof_of_presence_in_the_last_15_minutes() {
    let world = World::new();
    let issued = world.sign_in(world.user(1));
    let token = issued.token.expose_secret();
    world.advance((15 * MINUTE).checked_sub(Duration::from_secs(1)).unwrap());
    assert!(require(&world.cx_with_token(token), Requirement::FreshSession).is_ok());
    world.advance(Duration::from_secs(1));
    let error = require(&world.cx_with_token(token), Requirement::FreshSession).unwrap_err();
    assert_eq!(error.code(), ErrorCode::ReauthenticationRequired);
    assert!(require(&world.cx_with_token(token), Requirement::Session).is_ok());
}

#[test]
fn ses_5_a_route_that_needs_a_session_refuses_an_anonymous_request() {
    let world = World::new();
    let cx = world.cx(Caller::default());
    assert!(require(&cx, Requirement::Anonymous).is_ok());
    for requirement in [
        Requirement::Session,
        Requirement::FreshSession,
        Requirement::FreshSecondFactor,
    ] {
        let error = require(&cx, requirement).unwrap_err();
        assert_eq!(error.code(), ErrorCode::Unauthenticated);
    }
}

#[test]
fn ses_5_step_up_must_match_the_route() {
    let world = World::with(|builder| builder.feature(TwoFactor));
    let user = world.user(1);
    let token = world.signed_in_with_factor(user);
    world.advance(16 * MINUTE);
    let cx = world.cx_with_token(&token);
    let renewed = now_or_never(step_up(&cx, AuthMethod::Password, Strength::Symmetric))
        .unwrap()
        .unwrap();
    let token = renewed.token.expose_secret().to_owned();
    let cx = world.cx_with_token(&token);
    assert!(require(&cx, Requirement::FreshSession).is_ok());
    let error = require(&cx, Requirement::FreshSecondFactor).unwrap_err();
    assert_eq!(error.code(), ErrorCode::ReauthenticationRequired);
    let token = totp_step_up(&world, &token, GOOD_CODE).unwrap();
    let cx = world.cx_with_token(&token);
    assert!(require(&cx, Requirement::FreshSecondFactor).is_ok());
    assert_eq!(cx.session().unwrap().session.fresh_assurance, 2);
}

/// Signs `user` in with `method` in a known browser, and gives the session token.
fn signed_in_with(world: &World, user: pqauth_types::UserId, method: AuthMethod) -> String {
    let device = world.sign_in(user).device.unwrap();
    let caller = Caller {
        known_device: Some(pqauth_types::Secret::new(device.expose_secret().to_owned())),
        ..Caller::default()
    };
    let attempt = Authenticated::new(user).method(method, Strength::Symmetric);
    let Ok(SignInOutcome::Complete(issued)) = world.complete(&world.cx(caller), attempt) else {
        panic!("the sign-in did not complete");
    };
    issued.token.expose_secret().to_owned()
}

fn email_code_step_up(world: &World, token: &str) -> String {
    world.advance(16 * MINUTE);
    let cx = world.cx_with_token(token);
    let renewed = now_or_never(step_up(&cx, AuthMethod::EmailCode, Strength::Symmetric))
        .unwrap()
        .unwrap();
    renewed.token.expose_secret().to_owned()
}

#[test]
fn ses_5_tfa_6_an_email_code_step_up_after_another_first_factor_is_a_second_factor() {
    let world = World::new();
    let user = world.user(1);
    let token = signed_in_with(&world, user, AuthMethod::Password);
    let token = email_code_step_up(&world, &token);
    let cx = world.cx_with_token(&token);
    assert_eq!(cx.session().unwrap().session.fresh_assurance, 2);
    assert!(require(&cx, Requirement::FreshSecondFactor).is_ok());
}

#[test]
fn ses_5_tfa_6_an_email_code_step_up_is_not_a_second_factor_when_the_email_code_is_the_first_factor()
 {
    let world = World::new();
    let user = world.user(1);
    let token = signed_in_with(&world, user, AuthMethod::EmailCode);
    let token = email_code_step_up(&world, &token);
    let cx = world.cx_with_token(&token);
    assert_eq!(cx.session().unwrap().session.fresh_assurance, 1);
    let error = require(&cx, Requirement::FreshSecondFactor).unwrap_err();
    assert_eq!(error.code(), ErrorCode::ReauthenticationRequired);
}

#[test]
fn ses_5_tfa_6_an_email_code_step_up_after_an_email_link_is_not_a_second_factor() {
    let world = World::new();
    let user = world.user(1);
    let token = signed_in_with(&world, user, AuthMethod::EmailLink);
    let token = email_code_step_up(&world, &token);
    let cx = world.cx_with_token(&token);
    assert_eq!(cx.session().unwrap().session.fresh_assurance, 1);
    let error = require(&cx, Requirement::FreshSecondFactor).unwrap_err();
    assert_eq!(error.code(), ErrorCode::ReauthenticationRequired);
}

#[test]
fn ses_5_a_wrong_answer_to_a_step_up_keeps_the_token() {
    let world = World::with(|builder| builder.feature(TwoFactor));
    let token = world.signed_in_with_factor(world.user(1));
    assert_eq!(
        totp_step_up(&world, &token, b"000000"),
        Err(ErrorCode::InvalidCredentials)
    );
    assert!(world.cx_with_token(&token).session().is_some());
}

#[test]
fn ses_5_a_step_up_needs_a_session() {
    let world = World::with(|builder| builder.feature(TwoFactor));
    let cx = world.cx(Caller::default());
    let input = ReauthenticateInput {
        method: FactorKind::Totp,
    };
    let error = now_or_never(reauthenticate(&cx, &input, RawInput { body: GOOD_CODE }))
        .unwrap()
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::Unauthenticated);
}

#[test]
fn ses_6_the_list_of_sessions_has_identifiers_and_never_tokens() {
    let world = World::new();
    let user = world.user(1);
    let first = world.sign_in(user);
    let second = world.sign_in(user);
    let cx = world.cx_with_token(second.token.expose_secret());
    let reply = now_or_never(list_sessions(&cx)).unwrap().unwrap();
    let body = serde_json::to_value(&reply.body).unwrap();
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    let text = body.to_string();
    assert!(!text.contains("pqs_"));
    assert!(text.contains(&first.id.to_string()));
    let current: Vec<bool> = items
        .iter()
        .map(|item| item["current"].as_bool().unwrap())
        .collect();
    assert_eq!(current.iter().filter(|c| **c).count(), 1);
}

#[test]
fn ses_6_revocation_by_identifier_is_immediate() {
    let world = World::new();
    let user = world.user(1);
    let first = world.sign_in(user);
    let second = world.sign_in(user);
    let cx = world.cx_with_token(second.token.expose_secret());
    let reply = now_or_never(revoke_session(&cx, first.id))
        .unwrap()
        .unwrap();
    assert!(matches!(reply.effects.session, SessionEffect::Keep));
    assert!(
        world
            .cx_with_token(first.token.expose_secret())
            .session()
            .is_none()
    );
    assert!(
        world
            .cx_with_token(second.token.expose_secret())
            .session()
            .is_some()
    );
    let again = now_or_never(revoke_session(&cx, first.id))
        .unwrap()
        .unwrap_err();
    assert_eq!(again.code(), ErrorCode::NotFound);
}

#[test]
fn ses_6_a_user_cannot_revoke_the_session_of_another_user() {
    let world = World::new();
    let ada = world.sign_in(world.user(1));
    let bob = world.sign_in(world.user(2));
    let cx = world.cx_with_token(bob.token.expose_secret());
    let error = now_or_never(revoke_session(&cx, ada.id))
        .unwrap()
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::NotFound);
    assert!(
        world
            .cx_with_token(ada.token.expose_secret())
            .session()
            .is_some()
    );
}

#[test]
fn ses_6_revoke_all_sessions_except_the_current_one() {
    let world = World::new();
    let user = world.user(1);
    let others: Vec<_> = (0..3).map(|_| world.sign_in(user)).collect();
    let current = world.sign_in(user);
    let cx = world.cx_with_token(current.token.expose_secret());
    let input = RevokeSessionsInput { keep_current: true };
    let reply = now_or_never(revoke_sessions(&cx, &input)).unwrap().unwrap();
    assert!(matches!(reply.effects.session, SessionEffect::Keep));
    for other in &others {
        assert!(
            world
                .cx_with_token(other.token.expose_secret())
                .session()
                .is_none()
        );
    }
    assert_eq!(world.ports.store.session_count(user), 1);
    let input = RevokeSessionsInput {
        keep_current: false,
    };
    let reply = now_or_never(revoke_sessions(&cx, &input)).unwrap().unwrap();
    assert!(matches!(reply.effects.session, SessionEffect::Clear));
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn ses_6_listing_and_revoking_other_sessions_needs_a_fresh_session() {
    let world = World::new();
    let user = world.user(1);
    let other = world.sign_in(user);
    let current = world.sign_in(user);
    world.advance(16 * MINUTE);
    let cx = world.cx_with_token(current.token.expose_secret());
    let codes = [
        now_or_never(list_sessions(&cx))
            .unwrap()
            .unwrap_err()
            .code(),
        now_or_never(revoke_session(&cx, other.id))
            .unwrap()
            .unwrap_err()
            .code(),
        now_or_never(revoke_sessions(
            &cx,
            &RevokeSessionsInput { keep_current: true },
        ))
        .unwrap()
        .unwrap_err()
        .code(),
    ];
    assert_eq!(codes, [ErrorCode::ReauthenticationRequired; 3]);
    assert_eq!(world.ports.store.session_count(user), 2);
}

#[test]
fn ses_6_sign_out_deletes_the_row_clears_the_session_and_emits_the_event() {
    let log = Arc::new(EventLog::default());
    let listener = Arc::clone(&log);
    let world = World::with(move |builder| builder.feature(Listening(listener)));
    let user = world.user(1);
    let issued = world.sign_in(user);
    let token = issued.token.expose_secret();
    let cx = world.cx_with_token(token);
    let reply = now_or_never(sign_out(&cx)).unwrap().unwrap();
    assert!(matches!(reply.effects.session, SessionEffect::Clear));
    assert!(world.cx_with_token(token).session().is_none());
    assert_eq!(log.events(), [KernelEvent::SessionRevoked(issued.id)]);
}

#[test]
fn ses_6_an_anonymous_session_read_gives_null_and_a_signed_in_read_gives_the_session() {
    let world = World::new();
    let reply = now_or_never(get_session(&world.cx(Caller::default())))
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::to_value(&reply.body).unwrap(),
        serde_json::json!({ "session": null })
    );
    let issued = world.sign_in(world.user(1));
    let token = issued.token.expose_secret();
    let reply = now_or_never(get_session(&world.cx_with_token(token)))
        .unwrap()
        .unwrap();
    let body = serde_json::to_value(&reply.body).unwrap();
    assert_eq!(body["session"]["id"], issued.id.to_string());
    assert_eq!(body["user"]["email"], "user1@example.com");
    assert!(!body.to_string().contains("pqs_"));
    let cleared = now_or_never(get_session(
        &world.resolve(caller_with_token("pqs_x")).unwrap(),
    ))
    .unwrap()
    .unwrap();
    assert!(matches!(cleared.effects.session, SessionEffect::Clear));
}

#[test]
fn ses_5_a_step_up_with_a_method_that_is_not_a_second_factor_gives_assurance_1() {
    let world = World::new();
    let user = world.user(1);
    let token = signed_in_with(&world, user, AuthMethod::Password);
    let cx = world.cx_with_token(&token);
    let renewed = now_or_never(step_up(&cx, AuthMethod::Password, Strength::Symmetric))
        .unwrap()
        .unwrap();
    assert_eq!(renewed.assurance, 1);
    let cx = world.cx_with_token(renewed.token.expose_secret());
    let session = &cx.session().unwrap().session;
    assert_eq!(session.assurance, 1);
    assert_eq!(session.fresh_assurance, 1);
}

#[test]
fn ses_4_a_rotation_keeps_the_classical_mark_of_the_session() {
    let world = World::new();
    let user = world.user(1);
    let attempt = Authenticated::new(user).method(AuthMethod::Provider, Strength::Classical);
    let Ok(SignInOutcome::Complete(issued)) = world.complete(&world.cx(Caller::default()), attempt)
    else {
        panic!("the sign-in did not complete");
    };
    let cx = world.cx_with_token(issued.token.expose_secret());
    let rotated = now_or_never(rotate_token(&cx)).unwrap().unwrap();
    let cx = world.cx_with_token(rotated.token.expose_secret());
    assert!(cx.session().unwrap().session.classical);
}

#[test]
fn ses_4_only_a_classical_step_up_marks_the_session_classical() {
    let world = World::new();
    let user = world.user(1);
    let issued = world.sign_in(user);
    let cx = world.cx_with_token(issued.token.expose_secret());
    let symmetric = now_or_never(step_up(&cx, AuthMethod::Password, Strength::Symmetric))
        .unwrap()
        .unwrap();
    let cx = world.cx_with_token(symmetric.token.expose_secret());
    assert!(!cx.session().unwrap().session.classical);
    let classical = now_or_never(step_up(&cx, AuthMethod::Provider, Strength::Classical))
        .unwrap()
        .unwrap();
    let cx = world.cx_with_token(classical.token.expose_secret());
    assert!(cx.session().unwrap().session.classical);
}

#[test]
fn ses_6_the_list_of_sessions_marks_the_session_of_the_request_as_current() {
    let world = World::new();
    let user = world.user(1);
    let first = world.sign_in(user);
    let second = world.sign_in(user);
    for (mine, other) in [(&first, &second), (&second, &first)] {
        let cx = world.cx_with_token(mine.token.expose_secret());
        let reply = now_or_never(list_sessions(&cx)).unwrap().unwrap();
        let body = serde_json::to_value(&reply.body).unwrap();
        let current = |id: pqauth_types::SessionId| {
            body["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|item| item["id"] == id.to_string())
                .unwrap()["current"]
                .as_bool()
                .unwrap()
        };
        assert!(current(mine.id));
        assert!(!current(other.id));
    }
}

/// A fake feature with recovery codes: its verifier accepts [`GOOD_CODE`].
struct RecoveryCodes;

impl pqauth_core::contracts::FactorVerifier for RecoveryCodes {
    fn kind(&self) -> FactorKind {
        FactorKind::RecoveryCode
    }

    fn verify<'a>(
        &'a self,
        _cx: &'a pqauth_core::Cx<'a>,
        _user: pqauth_types::UserId,
        _challenge: Option<pqauth_types::ChallengeId>,
        answer: RawInput<'a>,
    ) -> pqauth_core::ports::BoxFuture<'a, Result<(), pqauth_core::AuthError>> {
        let correct = answer.body == GOOD_CODE;
        Box::pin(async move {
            if correct {
                Ok(())
            } else {
                Err(pqauth_core::AuthError::new(ErrorCode::InvalidCredentials))
            }
        })
    }
}

impl pqauth_core::feature::Feature for RecoveryCodes {
    fn id(&self) -> pqauth_core::feature::FeatureId {
        pqauth_core::feature::FeatureId::TwoFactor
    }

    fn routes(&self) -> &'static [pqauth_core::route::Route] {
        &[]
    }

    fn contracts(&self, reg: &mut pqauth_core::contracts::Contracts) {
        reg.factor_verifier(Arc::new(Self));
    }

    fn call<'a>(
        &'a self,
        _cx: &'a pqauth_core::Cx<'a>,
        _op: pqauth_core::operation::OperationId,
        _input: RawInput<'a>,
    ) -> pqauth_core::ports::BoxFuture<
        'a,
        Result<pqauth_core::feature::RawReply, pqauth_core::AuthError>,
    > {
        Box::pin(async { Err(pqauth_core::AuthError::new(ErrorCode::NotFound)) })
    }
}

#[test]
fn ses_5_a_recovery_code_is_a_second_factor_for_a_step_up() {
    let world = World::with(|builder| builder.feature(RecoveryCodes));
    let user = world.user(1);
    let issued = world.sign_in(user);
    let cx = world.cx_with_token(issued.token.expose_secret());
    let input = ReauthenticateInput {
        method: FactorKind::RecoveryCode,
    };
    let reply = now_or_never(reauthenticate(&cx, &input, RawInput { body: GOOD_CODE }))
        .unwrap()
        .unwrap();
    let cx = world.cx_with_token(&issued_token(&reply));
    let session = &cx.session().unwrap().session;
    assert_eq!(session.fresh_assurance, 2);
    let methods = world.ports.store.session_methods(session.id);
    assert_eq!(methods.last().unwrap().method, AuthMethod::RecoveryCode);
}

/// The callback of a provider has no session cookie. It finds the session by its identifier.
#[test]
fn ses_5_a_session_found_by_its_identifier_gets_a_step_up_with_no_credential() {
    let world = World::new();
    let issued = world.sign_in(world.user(1));
    let old = issued.token.expose_secret();
    world.advance(16 * MINUTE);
    let cx = world.cx(Caller::default());
    let found = now_or_never(find_session(&cx, issued.id)).unwrap();
    let found = found.unwrap().unwrap();
    assert_eq!(found.user.id, issued.user.id);

    let step = step_up_session(&cx, &found, AuthMethod::Provider, Strength::Classical);
    let renewed = now_or_never(step).unwrap().unwrap();
    assert_eq!(renewed.id, issued.id);
    assert!(world.cx_with_token(old).session().is_none());
    let cx = world.cx_with_token(renewed.token.expose_secret());
    let session = &cx.session().unwrap().session;
    assert_eq!((session.assurance, session.fresh_assurance), (1, 1));
    assert!(session.classical);
    assert!(require(&cx, Requirement::FreshSession).is_ok());
    assert!(require(&cx, Requirement::FreshSecondFactor).is_err());
}

#[test]
fn ses_5_a_session_that_ended_is_not_found_by_its_identifier() {
    let world = World::new();
    let issued = world.sign_in(world.user(1));
    let cx = world.cx_with_token(issued.token.expose_secret());
    let found = now_or_never(find_session(&cx, issued.id)).unwrap();
    let found = found.unwrap().unwrap();
    now_or_never(sign_out(&cx)).unwrap().unwrap();
    let gone = now_or_never(find_session(&cx, issued.id)).unwrap();
    assert!(gone.unwrap().is_none());
    let step = step_up_session(&cx, &found, AuthMethod::Provider, Strength::Classical);
    let error = now_or_never(step).unwrap().unwrap_err();
    assert_eq!(error.code(), ErrorCode::Unauthenticated);
}

/// SES-3: the step-up compares the digest that it read. Thus a rotation after the read wins.
#[test]
fn ses_5_a_token_that_changed_after_the_read_refuses_the_step_up() {
    let world = World::new();
    let issued = world.sign_in(world.user(1));
    let cx = world.cx_with_token(issued.token.expose_secret());
    let found = now_or_never(find_session(&cx, issued.id)).unwrap();
    let found = found.unwrap().unwrap();
    let rotated = now_or_never(rotate_token(&cx)).unwrap().unwrap();
    let step = step_up_session(&cx, &found, AuthMethod::Provider, Strength::Classical);
    let error = now_or_never(step).unwrap().unwrap_err();
    assert_eq!(error.code(), ErrorCode::Unauthenticated);
    let token = rotated.token.expose_secret();
    assert!(world.cx_with_token(token).session().is_some());
}

/// STO-2: a feature writes a prepared step-up in its own batch. The preparation writes nothing.
#[test]
fn ses_5_a_prepared_step_up_writes_nothing_and_shows_no_token() {
    let world = World::new();
    let issued = world.sign_in(world.user(1));
    let token = issued.token.expose_secret();
    let cx = world.cx_with_token(token);
    let resolved = cx.session().unwrap();
    let at = resolved.session.created_at;
    let prepared = prepare_step_up(
        &cx,
        resolved,
        AuthMethod::EmailLink,
        Strength::Symmetric,
        at,
    );
    let prepared = now_or_never(prepared).unwrap().unwrap();
    assert!(world.cx_with_token(token).session().is_some());
    assert_eq!(prepared.rotation.fresh_assurance, 1);
    assert_eq!(prepared.rotation.authenticated_at, at);
    let debug = format!("{prepared:?}");
    assert!(!debug.contains("pqs_"), "{debug}");
    let written = world
        .ports
        .store
        .rotate_session(issued.id, &prepared.old, &prepared.rotation);
    assert!(now_or_never(written).unwrap().unwrap());
    let reply = step_up_reply(prepared.issued());
    assert!(
        world
            .cx_with_token(&issued_token(&reply))
            .session()
            .is_some()
    );
}
