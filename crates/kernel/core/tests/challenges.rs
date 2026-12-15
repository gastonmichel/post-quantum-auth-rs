//! The scenarios of the sign-in result, the challenge store and the binding secret
//! (ARC-5, ARC-6, API-7, STO-12, CRY-7, SES-3).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use core::time::Duration;

use pqauth_core::contracts::{Authenticated, FactorKind};
use pqauth_core::feature::RawInput;
use pqauth_core::limits::{Limit, RateLimits};
use pqauth_core::operation::{Reply, SessionEffect};
use pqauth_core::session::{AuthMethod, Strength};
use pqauth_core::sign_in::{
    CHALLENGE_COOKIE, SignInOutcome, SignInOutput, VerifyChallengeInput, sign_in_reply,
    verify_challenge,
};
use pqauth_core::{AuthError, Caller, ErrorCode, Transport};
use pqauth_testkit::now_or_never;
use pqauth_types::ChallengeId;
use world::{Banned, GOOD_CODE, TwoFactor, World, caller_with_binding, pending_challenge};

fn two_factor_world() -> World {
    World::with(|builder| builder.feature(TwoFactor))
}

fn totp() -> VerifyChallengeInput {
    VerifyChallengeInput {
        method: FactorKind::Totp,
        token: None,
        trust_device: false,
    }
}

fn verify(
    world: &World,
    caller: Caller,
    id: ChallengeId,
    code: &[u8],
) -> Result<Reply<SignInOutput>, AuthError> {
    let cx = world.cx(caller);
    now_or_never(verify_challenge(&cx, id, &totp(), RawInput { body: code })).unwrap()
}

fn code_of(result: Result<Reply<SignInOutput>, AuthError>) -> ErrorCode {
    result.unwrap_err().code()
}

#[test]
fn arc_5_a_gate_that_refuses_stops_the_sign_in() {
    let world = World::with(|builder| builder.feature(Banned));
    let user = world.user(1);
    let attempt = Authenticated::new(user).method(AuthMethod::EmailLink, Strength::Symmetric);
    let error = world
        .complete(&world.cx(Caller::default()), attempt)
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::PermissionDenied);
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn arc_5_a_gate_that_asks_for_a_factor_gives_a_challenge_and_no_session() {
    let world = two_factor_world();
    let user = world.user(1);
    let attempt = Authenticated::new(user).method(AuthMethod::EmailLink, Strength::Symmetric);
    let outcome = world
        .complete(&world.cx(Caller::default()), attempt)
        .unwrap();
    let SignInOutcome::ChallengeRequired {
        challenge,
        binding,
        methods,
        expires_at,
        ..
    } = outcome
    else {
        panic!("the sign-in did not ask for a challenge");
    };
    assert_eq!(methods, [FactorKind::Totp]);
    assert!(binding.expose_secret().starts_with("pqc_"));
    assert!(expires_at > world.now());
    assert_eq!(world.ports.store.session_count(user), 0);
    let row = world.ports.store.challenge(challenge).unwrap();
    assert_eq!(row.user_id, Some(user));
    assert_eq!(row.attempts, 0);
}

#[test]
fn sto_12_the_pending_sign_in_row_keeps_the_first_method_and_only_the_digest_of_the_binding() {
    use pqauth_core::challenge::ChallengeStore;
    use pqauth_crypto::token::{SecretToken, TokenKind, digest};

    let world = two_factor_world();
    let user = world.user(1);
    let (id, binding, _) = pending_challenge(&world, user);
    let (_, pending) = now_or_never(world.ports.store.find_pending_sign_in(id))
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(pending.first.method, AuthMethod::EmailLink);
    let token = SecretToken::parse(TokenKind::OneTime, &binding).unwrap();
    assert_eq!(pending.binding_digest.as_bytes(), digest(&token).as_bytes());
}

#[test]
fn api_7_a_browser_gets_the_binding_in_a_cookie_and_never_in_the_body() {
    let world = two_factor_world();
    let user = world.user(1);
    let attempt = Authenticated::new(user).method(AuthMethod::EmailLink, Strength::Symmetric);
    let cx = world.cx(Caller::default());
    let outcome = world.complete(&cx, attempt).unwrap();
    let SignInOutcome::ChallengeRequired { ref binding, .. } = outcome else {
        panic!("the sign-in did not ask for a challenge");
    };
    let binding = binding.expose_secret().to_owned();
    let reply = sign_in_reply(&cx, outcome).unwrap();
    let body = serde_json::to_value(&reply.body).unwrap();
    assert_eq!(body["status"], "challenge_required");
    assert_eq!(body["challenge"]["methods"], serde_json::json!(["totp"]));
    assert!(body["challenge"].get("binding").is_none());
    assert!(body.get("session").is_none());
    assert!(!body.to_string().contains(&binding));
    let cookie = &reply.effects.client_state[0];
    assert_eq!(cookie.name, CHALLENGE_COOKIE);
    assert_eq!(cookie.name, "__Host-pqauth.challenge");
    assert_eq!(cookie.value.as_deref(), Some(binding.as_str()));
    assert_eq!(cookie.max_age, Duration::from_mins(15));
    assert!(!format!("{cookie:?}").contains(&binding));
}

#[test]
fn api_7_a_bearer_client_gets_the_binding_in_the_body() {
    let world = two_factor_world();
    let user = world.user(1);
    let attempt = Authenticated::new(user).method(AuthMethod::Provider, Strength::Classical);
    let cx = world.cx(Caller {
        transport: Transport::Body,
        ..Caller::default()
    });
    let outcome = world.complete(&cx, attempt).unwrap();
    let SignInOutcome::ChallengeRequired { ref binding, .. } = outcome else {
        panic!("the sign-in did not ask for a challenge");
    };
    let binding = binding.expose_secret().to_owned();
    let reply = sign_in_reply(&cx, outcome).unwrap();
    let body = serde_json::to_value(&reply.body).unwrap();
    assert_eq!(body["challenge"]["binding"], binding.as_str());
    assert_eq!(reply.effects.client_state, []);
}

#[test]
fn api_7_a_complete_sign_in_has_the_user_and_the_session() {
    let world = World::new();
    let user = world.user(1);
    let attempt = Authenticated::new(user).method(AuthMethod::EmailLink, Strength::Symmetric);
    let cx = world.cx(Caller::default());
    let outcome = world.complete(&cx, attempt).unwrap();
    let reply = sign_in_reply(&cx, outcome).unwrap();
    let body = serde_json::to_value(&reply.body).unwrap();
    assert_eq!(body["status"], "complete");
    assert_eq!(body["user"]["id"], user.to_string());
    assert_eq!(body["user"]["email"], "user1@example.com");
    assert_eq!(body["user"]["email_verified"], true);
    assert_eq!(
        body["session"]["methods"],
        serde_json::json!(["email_link"])
    );
    assert_eq!(body["session"]["assurance"], 1);
    assert!(body.get("challenge").is_none());
    let SessionEffect::Issue(issued) = &reply.effects.session else {
        panic!("the reply does not issue the session");
    };
    assert_eq!(body["session"]["id"], issued.id.to_string());
    assert!(!body.to_string().contains("pqs_"));
}

#[test]
fn api_7_a_missing_binding_gives_not_found_and_no_attempt() {
    let world = two_factor_world();
    let user = world.user(1);
    let (id, _, _) = pending_challenge(&world, user);
    let result = verify(&world, Caller::default(), id, GOOD_CODE);
    assert_eq!(code_of(result), ErrorCode::NotFound);
    assert_eq!(world.ports.store.challenge(id).unwrap().attempts, 0);
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn api_7_a_wrong_binding_gives_not_found_and_no_attempt() {
    let world = two_factor_world();
    let user = world.user(1);
    let (id, binding, _) = pending_challenge(&world, user);
    let (_, other, _) = pending_challenge(&world, user);
    for wrong in [
        other.as_str(),
        "pqc_short",
        &binding.replace("pqc_", "pqs_"),
    ] {
        let result = verify(&world, caller_with_binding(wrong), id, b"000000");
        assert_eq!(code_of(result), ErrorCode::NotFound, "{wrong}");
    }
    assert_eq!(world.ports.store.challenge(id).unwrap().attempts, 0);
}

#[test]
fn api_7_an_unknown_identifier_gives_the_same_answer_as_a_wrong_binding() {
    let world = two_factor_world();
    let user = world.user(1);
    let (id, binding, _) = pending_challenge(&world, user);
    let unknown = ChallengeId::new(world.now(), [9; 10]).unwrap();
    let wrong = verify(&world, caller_with_binding("pqc_short"), id, GOOD_CODE).unwrap_err();
    let missing = verify(&world, caller_with_binding(&binding), unknown, GOOD_CODE).unwrap_err();
    assert_eq!(wrong.code(), ErrorCode::NotFound);
    assert_eq!(missing.code(), wrong.code());
    assert_eq!(missing.detail(), wrong.detail());
}

#[test]
fn api_7_a_wrong_binding_does_not_show_that_the_challenge_expired_or_was_consumed() {
    let world = two_factor_world();
    let user = world.user(1);
    let (id, binding, _) = pending_challenge(&world, user);
    verify(&world, caller_with_binding(&binding), id, GOOD_CODE).unwrap();
    let result = verify(&world, Caller::default(), id, GOOD_CODE);
    assert_eq!(code_of(result), ErrorCode::NotFound);
    let (expired, _, _) = pending_challenge(&world, user);
    world.advance(Duration::from_hours(1));
    let result = verify(&world, Caller::default(), expired, GOOD_CODE);
    assert_eq!(code_of(result), ErrorCode::NotFound);
}

#[test]
fn api_7_the_correct_binding_and_factor_complete_the_sign_in_and_clear_the_cookie() {
    let world = two_factor_world();
    let user = world.user(1);
    let (id, binding, _) = pending_challenge(&world, user);
    let reply = verify(&world, caller_with_binding(&binding), id, GOOD_CODE).unwrap();
    let body = serde_json::to_value(&reply.body).unwrap();
    assert_eq!(body["status"], "complete");
    assert_eq!(
        body["session"]["methods"],
        serde_json::json!(["email_link", "totp"])
    );
    assert_eq!(body["session"]["assurance"], 2);
    let cleared = reply
        .effects
        .client_state
        .iter()
        .find(|state| state.name == CHALLENGE_COOKIE)
        .unwrap();
    assert_eq!(cleared.value, None);
    assert!(matches!(reply.effects.session, SessionEffect::Issue(_)));
    assert_eq!(world.ports.store.session_count(user), 1);
}

#[test]
fn api_7_with_the_correct_binding_an_expired_or_consumed_challenge_is_gone() {
    let world = two_factor_world();
    let user = world.user(1);
    let (id, binding, _) = pending_challenge(&world, user);
    verify(&world, caller_with_binding(&binding), id, GOOD_CODE).unwrap();
    let result = verify(&world, caller_with_binding(&binding), id, GOOD_CODE);
    assert_eq!(code_of(result), ErrorCode::ChallengeConsumed);
    let (expired, binding, _) = pending_challenge(&world, user);
    world.advance(Duration::from_mins(15));
    let result = verify(&world, caller_with_binding(&binding), expired, GOOD_CODE);
    assert_eq!(code_of(result), ErrorCode::ChallengeExpired);
}

#[test]
fn cry_7_each_wrong_answer_counts_and_the_fifth_cancels_the_challenge() {
    let world = two_factor_world();
    let user = world.user(1);
    let (id, binding, _) = pending_challenge(&world, user);
    for count in 1..=5 {
        let result = verify(&world, caller_with_binding(&binding), id, b"000000");
        assert_eq!(code_of(result), ErrorCode::InvalidCredentials);
        assert_eq!(world.ports.store.challenge(id).unwrap().attempts, count);
    }
    let result = verify(&world, caller_with_binding(&binding), id, GOOD_CODE);
    assert_eq!(code_of(result), ErrorCode::ChallengeConsumed);
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn arc_6_when_n_callers_answer_one_challenge_at_the_same_time_exactly_one_gets_a_session() {
    // ARC-7: the identifier limit is larger than the count of callers.
    let world = identifier_limit_world(100);
    let user = world.user(1);
    let (id, binding, _) = pending_challenge(&world, user);
    let barrier = std::sync::Barrier::new(12);
    let results: Vec<Result<(), ErrorCode>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..12)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    verify(&world, caller_with_binding(&binding), id, GOOD_CODE)
                        .map(|_| ())
                        .map_err(|error| error.code())
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect()
    });
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert!(
        results
            .iter()
            .filter_map(|result| result.err())
            .all(|code| code == ErrorCode::ChallengeConsumed)
    );
    assert_eq!(world.ports.store.session_count(user), 1);
}

#[test]
fn ses_3_session_fixation_a_completed_second_factor_gives_a_new_token_and_never_the_token_of_the_request()
 {
    let world = two_factor_world();
    let attacker = world.user(1);
    let victim = world.user(2);
    let planted = session_token(&world, attacker);
    let (id, binding, _) = pending_challenge(&world, victim);
    let caller = Caller {
        credential: Some(pqauth_types::Secret::new(planted.clone())),
        ..caller_with_binding(&binding)
    };
    let issued = session_of(verify(&world, caller, id, GOOD_CODE).unwrap());
    assert_ne!(issued, planted);
    let planted_cx = world.cx_with_token(&planted);
    assert_eq!(planted_cx.session().unwrap().user.id, attacker);
    let victim_cx = world.cx_with_token(&issued);
    assert_eq!(victim_cx.session().unwrap().user.id, victim);
}

/// Signs `user` in with the email link and the TOTP code, and gives the session token.
fn session_token(world: &World, user: pqauth_types::UserId) -> String {
    let (id, binding, _) = pending_challenge(world, user);
    session_of(verify(world, caller_with_binding(&binding), id, GOOD_CODE).unwrap())
}

fn session_of(reply: Reply<SignInOutput>) -> String {
    let SessionEffect::Issue(issued) = reply.effects.session else {
        panic!("the reply does not issue the session");
    };
    issued.token.expose_secret().to_owned()
}

fn identifier_limit_world(max: u64) -> World {
    World::with(|builder| {
        builder.feature(TwoFactor).rate_limits(RateLimits {
            identifier: Limit::new(max, Duration::from_mins(1)),
            ..RateLimits::default()
        })
    })
}

#[test]
fn arc_7_the_kernel_calls_the_identifier_limit_before_the_verifier_on_challenge_verification() {
    let world = identifier_limit_world(2);
    let user = world.user(1);
    let (id, binding, _) = pending_challenge(&world, user);
    for _ in 0..2 {
        let result = verify(&world, caller_with_binding(&binding), id, b"000000");
        assert_eq!(code_of(result), ErrorCode::InvalidCredentials);
    }
    let error = verify(&world, caller_with_binding(&binding), id, GOOD_CODE).unwrap_err();
    assert_eq!(error.code(), ErrorCode::RateLimited);
    assert_eq!(error.retry_after(), Some(Duration::from_mins(1)));
    assert_eq!(world.ports.store.challenge(id).unwrap().attempts, 2);
    assert_eq!(world.ports.store.session_count(user), 0);
}

#[test]
fn arc_7_a_new_challenge_for_the_same_user_gives_no_more_verifications() {
    let world = identifier_limit_world(2);
    let user = world.user(1);
    let (first, binding, _) = pending_challenge(&world, user);
    for _ in 0..2 {
        let result = verify(&world, caller_with_binding(&binding), first, b"000000");
        assert_eq!(code_of(result), ErrorCode::InvalidCredentials);
    }
    let (second, binding, _) = pending_challenge(&world, user);
    let result = verify(&world, caller_with_binding(&binding), second, GOOD_CODE);
    assert_eq!(code_of(result), ErrorCode::RateLimited);
    assert_eq!(world.ports.store.challenge(second).unwrap().attempts, 0);
}

#[test]
fn arc_7_a_wrong_binding_does_not_count_on_the_identifier_limit() {
    let world = identifier_limit_world(1);
    let user = world.user(1);
    let (id, binding, _) = pending_challenge(&world, user);
    for _ in 0..3 {
        let result = verify(&world, caller_with_binding("wrong"), id, GOOD_CODE);
        assert_eq!(code_of(result), ErrorCode::NotFound);
    }
    assert!(verify(&world, caller_with_binding(&binding), id, GOOD_CODE).is_ok());
}

/// A feature with only an email-code verifier, which counts its calls. It has no gate.
struct EmailVerifierOnly(std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl pqauth_core::contracts::FactorVerifier for EmailVerifierOnly {
    fn kind(&self) -> FactorKind {
        FactorKind::EmailCode
    }

    fn verify<'a>(
        &'a self,
        _cx: &'a pqauth_core::Cx<'a>,
        _user: pqauth_types::UserId,
        _challenge: Option<ChallengeId>,
        _answer: RawInput<'a>,
    ) -> pqauth_core::ports::BoxFuture<'a, Result<(), AuthError>> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Box::pin(async { Ok(()) })
    }
}

struct EmailVerifierFeature(std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl pqauth_core::feature::Feature for EmailVerifierFeature {
    fn id(&self) -> pqauth_core::feature::FeatureId {
        pqauth_core::feature::FeatureId::Passwordless
    }

    fn routes(&self) -> &'static [pqauth_core::route::Route] {
        &[]
    }

    fn contracts(&self, reg: &mut pqauth_core::contracts::Contracts) {
        reg.factor_verifier(std::sync::Arc::new(EmailVerifierOnly(self.0.clone())));
    }

    fn call<'a>(
        &'a self,
        _cx: &'a pqauth_core::Cx<'a>,
        _op: pqauth_core::operation::OperationId,
        _input: RawInput<'a>,
    ) -> pqauth_core::ports::BoxFuture<'a, Result<pqauth_core::feature::RawReply, AuthError>> {
        Box::pin(async { Err(AuthError::new(ErrorCode::NotFound)) })
    }
}

#[test]
fn tfa_1_a_kind_that_the_gate_did_not_give_is_refused_before_the_limit_and_the_verifier() {
    let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let feature = EmailVerifierFeature(calls.clone());
    let world = World::with(|builder| {
        builder
            .feature(TwoFactor)
            .feature(feature)
            .rate_limits(RateLimits {
                identifier: Limit::new(1, Duration::from_mins(1)),
                ..RateLimits::default()
            })
    });
    let user = world.user(1);
    let (id, binding, _) = pending_challenge(&world, user);
    let email = VerifyChallengeInput {
        method: FactorKind::EmailCode,
        token: None,
        trust_device: false,
    };
    for _ in 0..3 {
        let cx = world.cx(caller_with_binding(&binding));
        let result = now_or_never(verify_challenge(
            &cx,
            id,
            &email,
            RawInput { body: GOOD_CODE },
        ))
        .unwrap();
        assert_eq!(code_of(result), ErrorCode::ValidationFailed);
    }
    assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 0);
    assert_eq!(world.ports.store.challenge(id).unwrap().attempts, 0);
    let reply = verify(&world, caller_with_binding(&binding), id, GOOD_CODE).unwrap();
    assert!(matches!(reply.effects.session, SessionEffect::Issue(_)));
}

#[test]
fn tfa_1_the_sign_in_response_gives_the_factor_kinds_of_the_gate() {
    let world = two_factor_world();
    let user = world.user(1);
    let cx = world.cx(Caller::default());
    let attempt = Authenticated::new(user).method(AuthMethod::EmailLink, Strength::Symmetric);
    let outcome = world.complete(&cx, attempt).unwrap();
    let SignInOutcome::ChallengeRequired { challenge, .. } = &outcome else {
        panic!("the sign-in did not ask for a challenge");
    };
    let stored = now_or_never(world.auth.store().find_pending_sign_in(*challenge))
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(stored.1.factors, [FactorKind::Totp]);
    let body = serde_json::to_value(sign_in_reply(&cx, outcome).unwrap().body).unwrap();
    assert_eq!(body["challenge"]["methods"], serde_json::json!(["totp"]));
}

/// A gate that asks for a challenge with no factor kind.
struct AskNothing;

impl pqauth_core::contracts::SignInGate for AskNothing {
    fn check<'a>(
        &'a self,
        _cx: &'a pqauth_core::Cx<'a>,
        _attempt: &'a Authenticated,
    ) -> pqauth_core::ports::BoxFuture<'a, Result<pqauth_core::contracts::GateDecision, AuthError>>
    {
        Box::pin(async { Ok(pqauth_core::contracts::GateDecision::Challenge(Vec::new())) })
    }
}

struct EmptyGateFeature;

impl pqauth_core::feature::Feature for EmptyGateFeature {
    fn id(&self) -> pqauth_core::feature::FeatureId {
        pqauth_core::feature::FeatureId::TwoFactor
    }

    fn routes(&self) -> &'static [pqauth_core::route::Route] {
        &[]
    }

    fn contracts(&self, reg: &mut pqauth_core::contracts::Contracts) {
        reg.sign_in_gate(std::sync::Arc::new(AskNothing));
    }

    fn call<'a>(
        &'a self,
        _cx: &'a pqauth_core::Cx<'a>,
        _op: pqauth_core::operation::OperationId,
        _input: RawInput<'a>,
    ) -> pqauth_core::ports::BoxFuture<'a, Result<pqauth_core::feature::RawReply, AuthError>> {
        Box::pin(async { Err(AuthError::new(ErrorCode::NotFound)) })
    }
}

#[test]
fn tfa_1_a_gate_that_asks_for_a_challenge_with_no_factor_kind_stops_the_sign_in() {
    let world = World::with(|builder| builder.feature(EmptyGateFeature));
    let user = world.user(1);
    let attempt = Authenticated::new(user).method(AuthMethod::EmailLink, Strength::Symmetric);
    let error = world
        .complete(&world.cx(Caller::default()), attempt)
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::Internal);
    assert_eq!(world.ports.store.session_count(user), 0);
}

/// Gives five wrong answers to a new challenge of `user`. The fifth answer cancels it.
fn five_wrong_answers(world: &World, user: pqauth_types::UserId) {
    let (id, binding, _) = pending_challenge(world, user);
    for _ in 0..5 {
        let result = verify(world, caller_with_binding(&binding), id, b"000000");
        assert_eq!(code_of(result), ErrorCode::InvalidCredentials);
    }
    let result = verify(world, caller_with_binding(&binding), id, GOOD_CODE);
    assert_eq!(code_of(result), ErrorCode::ChallengeConsumed);
}

/// A world with the fake TOTP feature, an event sink, and an identifier limit that does
/// not stop the requests of a test.
fn lock_world() -> (World, pqauth_testkit::MemoryEventSink) {
    let sink = pqauth_testkit::MemoryEventSink::new();
    let world = World::with(|builder| {
        builder
            .feature(TwoFactor)
            .event_sink(sink.clone())
            .rate_limits(RateLimits {
                identifier: Limit::new(1000, Duration::from_mins(1)),
                ..RateLimits::default()
            })
    });
    (world, sink)
}

#[test]
fn tfa_7_ten_failures_stop_second_factor_verification_for_the_user_for_15_minutes() {
    let (world, _) = lock_world();
    let user = world.user(1);
    five_wrong_answers(&world, user);
    five_wrong_answers(&world, user);
    let (id, binding, _) = pending_challenge(&world, user);
    let error = verify(&world, caller_with_binding(&binding), id, GOOD_CODE).unwrap_err();
    assert_eq!(error.code(), ErrorCode::RateLimited);
    assert_eq!(error.retry_after(), Some(Duration::from_mins(15)));
    // The lock counts no attempt on the challenge, and gives no session.
    assert_eq!(world.ports.store.challenge(id).unwrap().attempts, 0);
    assert_eq!(world.ports.store.session_count(user), 0);
    // A different user has no lock.
    let other = world.user(2);
    let (id, binding, _) = pending_challenge(&world, other);
    assert!(verify(&world, caller_with_binding(&binding), id, GOOD_CODE).is_ok());
    world.advance(Duration::from_mins(15));
    let (id, binding, _) = pending_challenge(&world, user);
    assert!(verify(&world, caller_with_binding(&binding), id, GOOD_CODE).is_ok());
}

#[test]
fn tfa_7_the_lock_sends_one_second_factor_attempts_notice_and_one_event() {
    use pqauth_core::events::EventKind;

    let (world, sink) = lock_world();
    let user = world.user(1);
    five_wrong_answers(&world, user);
    five_wrong_answers(&world, user);
    let (id, binding, _) = pending_challenge(&world, user);
    let result = verify(&world, caller_with_binding(&binding), id, b"000000");
    assert_eq!(code_of(result), ErrorCode::RateLimited);
    world.ports.spawner.run_until_idle();
    let notices: Vec<_> = world
        .ports
        .outbox
        .messages()
        .into_iter()
        .filter(|message| message.type_name() == "SecondFactorAttempts")
        .collect();
    assert_eq!(notices.len(), 1);
    let pqauth_core::mail::OutboundEmail::SecondFactorAttempts(notice) = &notices[0] else {
        panic!("not a SecondFactorAttempts message");
    };
    assert_eq!(notice.to.as_str(), "user1@example.com");
    let locks: Vec<_> = sink
        .events()
        .into_iter()
        .filter(|event| event.kind == EventKind::SecondFactorLocked)
        .collect();
    assert_eq!(locks.len(), 1);
    assert_eq!(locks[0].subject, Some(user.into()));
}

#[test]
fn tfa_7_the_lock_counts_the_failures_of_a_step_up_and_stops_a_step_up() {
    use pqauth_core::sessions::{ReauthenticateInput, reauthenticate};

    let (world, _) = lock_world();
    let user = world.user(1);
    let token = world.signed_in_with_factor(user);
    // TFA-7: the correct answer of the sign-in used one attempt of the first window.
    world.advance(Duration::from_mins(15));
    let step_up = |code: &[u8]| {
        let cx = world.cx_with_token(&token);
        let input = ReauthenticateInput {
            method: FactorKind::Totp,
        };
        now_or_never(reauthenticate(&cx, &input, RawInput { body: code })).unwrap()
    };
    for _ in 0..10 {
        assert_eq!(
            step_up(b"000000").unwrap_err().code(),
            ErrorCode::InvalidCredentials
        );
    }
    assert_eq!(
        step_up(GOOD_CODE).unwrap_err().code(),
        ErrorCode::RateLimited
    );
    let (id, binding, _) = pending_challenge(&world, user);
    let result = verify(&world, caller_with_binding(&binding), id, GOOD_CODE);
    assert_eq!(code_of(result), ErrorCode::RateLimited);
}

/// A feature that says that only the user 1 has a second factor.
struct FirstUserHasFactor;

impl pqauth_core::contracts::SecondFactorStatus for FirstUserHasFactor {
    fn has_second_factor<'a>(
        &'a self,
        _cx: &'a pqauth_core::Cx<'a>,
        user: pqauth_types::UserId,
    ) -> pqauth_core::ports::BoxFuture<'a, Result<bool, AuthError>> {
        let first = user == pqauth_testkit::fixtures::user_id(1);
        Box::pin(async move { Ok(first) })
    }
}

struct StatusFeature;

impl pqauth_core::feature::Feature for StatusFeature {
    fn id(&self) -> pqauth_core::feature::FeatureId {
        pqauth_core::feature::FeatureId::TwoFactor
    }

    fn routes(&self) -> &'static [pqauth_core::route::Route] {
        &[]
    }

    fn contracts(&self, reg: &mut pqauth_core::contracts::Contracts) {
        reg.second_factor_status(std::sync::Arc::new(FirstUserHasFactor));
    }

    fn call<'a>(
        &'a self,
        _cx: &'a pqauth_core::Cx<'a>,
        _op: pqauth_core::operation::OperationId,
        _input: RawInput<'a>,
    ) -> pqauth_core::ports::BoxFuture<'a, Result<pqauth_core::feature::RawReply, AuthError>> {
        Box::pin(async { Err(AuthError::new(ErrorCode::NotFound)) })
    }
}

#[test]
fn tfa_8_the_kernel_gets_the_value_the_user_has_a_second_factor_from_the_features() {
    use pqauth_core::contracts::has_second_factor;

    let world = World::with(|builder| builder.feature(StatusFeature));
    let first = world.user(1);
    let second = world.user(2);
    let cx = world.cx(Caller::default());
    assert!(
        now_or_never(has_second_factor(&cx, first))
            .unwrap()
            .unwrap()
    );
    assert!(
        !now_or_never(has_second_factor(&cx, second))
            .unwrap()
            .unwrap()
    );
    // With no feature that gives the value, no user has a second factor.
    let plain = World::new();
    let cx = plain.cx(Caller::default());
    assert!(
        !now_or_never(has_second_factor(&cx, first))
            .unwrap()
            .unwrap()
    );
}

#[test]
fn sto_12_each_challenge_purpose_has_its_column_value() {
    use pqauth_core::challenge::ChallengePurpose;

    let values = [
        (ChallengePurpose::SignInPending, "sign_in_pending"),
        (ChallengePurpose::DeviceConfirmation, "device_confirmation"),
        (ChallengePurpose::PasswordReset, "password_reset"),
        (ChallengePurpose::EmailVerification, "email_verification"),
        (ChallengePurpose::EmailChangeVerify, "email_change_verify"),
        (ChallengePurpose::EmailChangeApprove, "email_change_approve"),
    ];
    for (purpose, value) in values {
        assert_eq!(purpose.as_str(), value);
    }
}

#[test]
fn api_4_a_bearer_client_with_a_known_device_gets_no_device_cookie() {
    use pqauth_core::device::DEVICE_COOKIE;

    let world = World::new();
    let user = world.user(1);
    let device = world.sign_in(user).device.unwrap();
    let cx = world.cx(Caller {
        transport: Transport::Body,
        known_device: Some(pqauth_types::Secret::new(device.expose_secret().to_owned())),
        ..Caller::default()
    });
    let attempt = Authenticated::new(user).method(AuthMethod::EmailLink, Strength::Symmetric);
    let outcome = world.complete(&cx, attempt).unwrap();
    let SignInOutcome::Complete(ref issued) = outcome else {
        panic!("the sign-in did not complete");
    };
    assert!(issued.device_extended);
    let reply = sign_in_reply(&cx, outcome).unwrap();
    assert!(
        reply
            .effects
            .client_state
            .iter()
            .all(|state| state.name != DEVICE_COOKIE),
        "{:?}",
        reply.effects.client_state
    );
}
