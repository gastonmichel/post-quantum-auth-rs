//! The kernel part of a passkey as a second factor (PKY-12): the method and the strength of an
//! answer, the assurance, the strict rule and the limits.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod world;

use core::time::Duration;
use std::sync::Arc;

use pqauth_core::contracts::{
    Authenticated, Contracts, FactorKind, FactorProof, FactorVerifier, GateDecision,
    SecondFactorRequirement, SecondFactorRule, SecondFactorStatus, SignInGate,
};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::operation::{OperationId, SessionEffect};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::session::{AuthMethod, Strength};
use pqauth_core::sessions::{ReauthenticateInput, reauthenticate, session_methods};
use pqauth_core::sign_in::{SignInOutcome, VerifyChallengeInput, verify_challenge};
use pqauth_core::{AuthError, Caller, Cx, ErrorCode};
use pqauth_testkit::now_or_never;
use pqauth_types::{ChallengeId, UserId};
use world::{World, caller_with_binding};

/// The answer that the fake passkey verifier accepts with user verification.
const VERIFIED: &[u8] = b"verified";
/// The answer that the fake passkey verifier accepts with no user verification.
const PRESENT: &[u8] = b"present";
/// The answer of a classical passkey that the fake passkey verifier accepts (PKY-14).
const CLASSICAL: &[u8] = b"classical";

/// A fake feature: its gate asks each user for a passkey or a TOTP code, its passkey verifier
/// accepts [`VERIFIED`] and [`PRESENT`], its TOTP verifier accepts [`CODE`], and it gives `rule`
/// for each user.
struct PasskeyFactor(SecondFactorRule);

struct AskPasskey;

impl SignInGate for AskPasskey {
    fn check<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _attempt: &'a Authenticated,
    ) -> BoxFuture<'a, Result<GateDecision, AuthError>> {
        Box::pin(async {
            Ok(GateDecision::Challenge(vec![
                FactorKind::Passkey,
                FactorKind::Totp,
            ]))
        })
    }
}

struct PasskeyVerifier;

impl FactorVerifier for PasskeyVerifier {
    fn kind(&self) -> FactorKind {
        FactorKind::Passkey
    }

    fn verify<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        user: UserId,
        challenge: Option<ChallengeId>,
        answer: RawInput<'a>,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async move {
            self.verify_answer(cx, user, challenge, answer)
                .await
                .map(|_| ())
        })
    }

    fn verify_answer<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
        _challenge: Option<ChallengeId>,
        answer: RawInput<'a>,
    ) -> BoxFuture<'a, Result<FactorProof, AuthError>> {
        let body = answer.body;
        Box::pin(async move {
            match body {
                VERIFIED => Ok(FactorProof::new(Strength::PostQuantum, true)),
                PRESENT => Ok(FactorProof::new(Strength::PostQuantum, false)),
                CLASSICAL => Ok(FactorProof::new(Strength::Classical, false)),
                _ => Err(AuthError::new(ErrorCode::InvalidCredentials)),
            }
        })
    }
}

/// The window of the identifier limit of ARC-7.
const MINUTE: Duration = Duration::from_mins(1);

/// The answer that the fake TOTP verifier accepts.
const CODE: &[u8] = b"code";

struct TotpVerifier;

impl FactorVerifier for TotpVerifier {
    fn kind(&self) -> FactorKind {
        FactorKind::Totp
    }

    fn verify<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
        _challenge: Option<ChallengeId>,
        answer: RawInput<'a>,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        let correct = answer.body == CODE;
        Box::pin(async move {
            if correct {
                Ok(())
            } else {
                Err(AuthError::new(ErrorCode::InvalidCredentials))
            }
        })
    }
}

struct Status;

impl SecondFactorStatus for Status {
    fn has_second_factor<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async { Ok(true) })
    }
}

struct Rule(SecondFactorRule);

impl SecondFactorRequirement for Rule {
    fn rule<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<SecondFactorRule, AuthError>> {
        let rule = self.0;
        Box::pin(async move { Ok(rule) })
    }
}

impl Feature for PasskeyFactor {
    fn id(&self) -> FeatureId {
        FeatureId::TwoFactor
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.sign_in_gate(Arc::new(AskPasskey));
        reg.factor_verifier(Arc::new(PasskeyVerifier));
        reg.factor_verifier(Arc::new(TotpVerifier));
        reg.second_factor_status(Arc::new(Status));
        reg.second_factor_requirement(Arc::new(Rule(self.0)));
    }

    fn call<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _op: OperationId,
        _input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        Box::pin(async { Err(AuthError::new(ErrorCode::NotFound)) })
    }
}

fn world(rule: SecondFactorRule) -> World {
    World::with(|builder| builder.feature(PasskeyFactor(rule)))
}

/// Signs `user` in with an email link, and gives the challenge and its binding.
fn pending(world: &World, user: UserId) -> (ChallengeId, String) {
    let attempt = Authenticated::new(user).method(AuthMethod::EmailLink, Strength::Symmetric);
    match world.complete(&world.cx(Caller::default()), attempt) {
        Ok(SignInOutcome::ChallengeRequired {
            challenge,
            binding,
            methods,
            ..
        }) => {
            assert_eq!(methods, [FactorKind::Passkey, FactorKind::Totp]);
            (challenge, binding.expose_secret().to_owned())
        }
        other => panic!("{other:?}"),
    }
}

/// Answers the challenge `id` with a passkey and the body `body`. Gives the session token, or
/// the error.
fn answer(
    world: &World,
    (id, binding): (ChallengeId, &str),
    body: &[u8],
) -> Result<String, ErrorCode> {
    answer_with(world, FactorKind::Passkey, (id, binding), body)
}

/// Answers the challenge `id` with the factor `method` and the body `body`.
fn answer_with(
    world: &World,
    method: FactorKind,
    (id, binding): (ChallengeId, &str),
    body: &[u8],
) -> Result<String, ErrorCode> {
    let cx = world.cx(caller_with_binding(binding));
    let input = VerifyChallengeInput {
        method,
        token: None,
        trust_device: false,
    };
    let reply = now_or_never(verify_challenge(&cx, id, &input, RawInput { body })).unwrap();
    let reply = reply.map_err(|error| error.code())?;
    let SessionEffect::Issue(issued) = reply.effects.session else {
        panic!("the reply does not issue the session");
    };
    Ok(issued.token.expose_secret().to_owned())
}

#[test]
fn pky_12_an_answer_with_a_passkey_gives_the_method_passkey_and_assurance_2() {
    // User verification is not necessary, because the first factor is a different proof.
    for body in [PRESENT, VERIFIED] {
        let world = world(SecondFactorRule::NotNecessary);
        let user = world.user(1);
        let (id, binding) = pending(&world, user);
        let token = answer(&world, (id, &binding), body).unwrap();
        let cx = world.cx_with_token(&token);
        let resolved = cx.session().unwrap();
        assert_eq!(resolved.session.assurance, 2);
        assert_eq!(resolved.session.fresh_assurance, 2);
        let methods = now_or_never(session_methods(&cx, resolved))
            .unwrap()
            .unwrap();
        let methods: Vec<_> = methods.iter().map(|r| (r.method, r.strength)).collect();
        assert_eq!(
            methods,
            [
                (AuthMethod::EmailLink, Strength::Symmetric),
                (AuthMethod::Passkey, Strength::PostQuantum)
            ]
        );
    }
}

#[test]
fn pky_12_tfa_8_a_passkey_after_a_different_first_factor_satisfies_each_rule() {
    for rule in [
        SecondFactorRule::Necessary,
        SecondFactorRule::NecessaryNotMailbox,
    ] {
        let world = world(rule);
        let user = world.user(1);
        let (id, binding) = pending(&world, user);
        let token = answer(&world, (id, &binding), PRESENT);
        assert!(token.is_ok(), "{rule:?}: {token:?}");
        assert_eq!(world.ports.store.session_count(user), 1);
    }
}

#[test]
fn pky_14_tfa_8_a_classical_passkey_satisfies_each_rule_and_the_session_is_classical() {
    for rule in [
        SecondFactorRule::Necessary,
        SecondFactorRule::NecessaryNotMailbox,
    ] {
        let world = world(rule);
        let user = world.user(1);
        let (id, binding) = pending(&world, user);
        let token = answer(&world, (id, &binding), CLASSICAL).unwrap();
        let cx = world.cx_with_token(&token);
        let resolved = cx.session().unwrap();
        // A passkey is not the mailbox. The session is classical (SES-4).
        assert_eq!(resolved.session.assurance, 2, "{rule:?}");
        assert!(resolved.session.classical, "{rule:?}");
    }
}

#[test]
fn pky_12_a_wrong_passkey_answer_gives_the_error_of_the_verifier() {
    let world = world(SecondFactorRule::NotNecessary);
    let user = world.user(1);
    let (id, binding) = pending(&world, user);
    assert_eq!(
        answer(&world, (id, &binding), b"wrong"),
        Err(ErrorCode::InvalidCredentials)
    );
    assert_eq!(world.ports.store.session_count(user), 0);
}

/// A verifier with no proof of its own: the default of the contract.
struct Plain;

impl FactorVerifier for Plain {
    fn kind(&self) -> FactorKind {
        FactorKind::Totp
    }

    fn verify<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
        _challenge: Option<ChallengeId>,
        _answer: RawInput<'a>,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async { Ok(()) })
    }
}

#[test]
fn pky_12_the_default_proof_of_a_verifier_is_symmetric_with_no_user_verification() {
    let world = World::new();
    let cx = world.cx(Caller::default());
    let user = world.user(1);
    let proof = now_or_never(Plain.verify_answer(&cx, user, None, RawInput { body: b"" }))
        .unwrap()
        .unwrap();
    assert_eq!(proof, FactorProof::new(Strength::Symmetric, false));
    assert_eq!(proof.strength, Strength::Symmetric);
    assert!(!proof.user_verified);
}

#[test]
fn pky_12_ses_5_the_step_up_method_passkey_comes_after_the_password() {
    use pqauth_core::contracts::StepUpMethod;
    assert_eq!(StepUpMethod::Passkey.as_str(), "passkey");
    let mut methods = vec![
        StepUpMethod::Provider,
        StepUpMethod::Totp,
        StepUpMethod::Passkey,
        StepUpMethod::Password,
    ];
    methods.sort_unstable();
    assert_eq!(
        methods,
        [
            StepUpMethod::Password,
            StepUpMethod::Passkey,
            StepUpMethod::Totp,
            StepUpMethod::Provider
        ]
    );
}

/// Starts the lock of TFA-7 for `user` with ten wrong TOTP codes on two challenges.
///
/// Each challenge starts one minute after the last one. Thus the identifier limit of ARC-7
/// does not stop the answers.
fn lock_with_totp(world: &World, user: UserId) {
    for _ in 0..2 {
        let (id, binding) = pending(world, user);
        for _ in 0..5 {
            let wrong = answer_with(world, FactorKind::Totp, (id, &binding), b"wrong");
            assert_eq!(wrong, Err(ErrorCode::InvalidCredentials));
        }
        world.advance(MINUTE);
    }
    let (id, binding) = pending(world, user);
    let locked = answer_with(world, FactorKind::Totp, (id, &binding), CODE);
    assert_eq!(locked, Err(ErrorCode::RateLimited));
}

#[test]
fn pky_12_tfa_7_the_lock_of_the_user_does_not_stop_a_passkey_answer() {
    let world = world(SecondFactorRule::NotNecessary);
    let user = world.user(1);
    lock_with_totp(&world, user);
    let (id, binding) = pending(&world, user);
    assert!(answer(&world, (id, &binding), PRESENT).is_ok());
}

#[test]
fn pky_12_tfa_7_a_passkey_answer_counts_on_the_challenge_but_not_on_the_user() {
    let world = world(SecondFactorRule::NotNecessary);
    let user = world.user(1);
    for _ in 0..3 {
        let (id, binding) = pending(&world, user);
        for _ in 0..5 {
            let wrong = answer(&world, (id, &binding), b"wrong");
            assert_eq!(wrong, Err(ErrorCode::InvalidCredentials));
        }
        // The sixth answer to one challenge is not examined (TFA-7).
        let sixth = answer(&world, (id, &binding), PRESENT);
        assert_eq!(sixth, Err(ErrorCode::ChallengeConsumed));
        // The identifier limit of ARC-7 applies to each answer. This test is not about it.
        world.advance(MINUTE);
    }
    // Fifteen wrong passkey answers gave no lock and used no answer of the user.
    let (id, binding) = pending(&world, user);
    assert!(answer_with(&world, FactorKind::Totp, (id, &binding), CODE).is_ok());
}

/// Signs `user` in with an email link and a passkey, and gives the session token.
fn session(world: &World, user: UserId) -> String {
    let (id, binding) = pending(world, user);
    answer(world, (id, &binding), VERIFIED).unwrap()
}

/// Proves presence again with the factor `method` and the body `body` (SES-5).
fn step_up_with(
    world: &World,
    token: &str,
    method: FactorKind,
    body: &[u8],
) -> Result<(), ErrorCode> {
    let cx = world.cx_with_token(token);
    let input = ReauthenticateInput { method };
    now_or_never(reauthenticate(&cx, &input, RawInput { body }))
        .unwrap()
        .map(|_| ())
        .map_err(|error| error.code())
}

#[test]
fn pky_12_tfa_7_the_lock_of_the_user_does_not_stop_a_passkey_step_up() {
    let world = world(SecondFactorRule::NotNecessary);
    let user = world.user(1);
    lock_with_totp(&world, user);
    let token = session(&world, user);
    assert_eq!(
        step_up_with(&world, &token, FactorKind::Totp, CODE),
        Err(ErrorCode::RateLimited)
    );
    assert_eq!(
        step_up_with(&world, &token, FactorKind::Passkey, PRESENT),
        Ok(())
    );
}

#[test]
fn pky_12_tfa_7_a_wrong_passkey_step_up_does_not_count_on_the_user() {
    let world = world(SecondFactorRule::NotNecessary);
    let user = world.user(1);
    let token = session(&world, user);
    for _ in 0..15 {
        let wrong = step_up_with(&world, &token, FactorKind::Passkey, b"wrong");
        assert_eq!(wrong, Err(ErrorCode::InvalidCredentials));
    }
    world.advance(MINUTE);
    assert_eq!(step_up_with(&world, &token, FactorKind::Totp, CODE), Ok(()));
}

#[test]
fn pky_12_the_default_passkey_choice_is_off() {
    use pqauth_core::contracts::has_passkey_choice;
    let world = world(SecondFactorRule::NotNecessary);
    let cx = world.cx(Caller::default());
    let user = world.user(1);
    // The fake feature has a second factor, but it does not give the choice.
    let value = now_or_never(has_passkey_choice(&cx, user)).unwrap();
    assert!(!value.unwrap());
    let empty = World::new();
    let cx = empty.cx(Caller::default());
    let value = now_or_never(has_passkey_choice(&cx, user)).unwrap();
    assert!(!value.unwrap());
}

/// Writes a session of `user` with the one method `first` at assurance 1, and gives its token.
fn session_with(world: &World, user: UserId, first: AuthMethod) -> String {
    use pqauth_core::session::{MethodRecord, Session, SessionRows, SessionStore as _};
    use pqauth_crypto::token::{self, TokenKind};
    use pqauth_testkit::FakeEntropy;
    use pqauth_types::SessionId;

    let token = token::generate(TokenKind::Session, &FakeEntropy::with_seed(9)).unwrap();
    let later = world.now_plus(Duration::from_hours(1));
    let strength = if first == AuthMethod::Passkey {
        Strength::PostQuantum
    } else {
        Strength::Symmetric
    };
    let rows = SessionRows {
        session: Session {
            id: SessionId::new(world.now(), [9; 10]).unwrap(),
            user_id: user,
            created_at: world.now(),
            last_seen_at: world.now(),
            idle_expires_at: later,
            absolute_expires_at: later,
            authenticated_at: world.now(),
            assurance: 1,
            fresh_assurance: 1,
            classical: false,
            persistent: true,
            ip: None,
            user_agent: None,
        },
        token_digest: token::digest(&token),
        methods: vec![MethodRecord {
            method: first,
            strength,
            at: world.now(),
        }],
    };
    now_or_never(world.ports.store.create_session(&rows))
        .unwrap()
        .unwrap();
    token.expose_secret().to_owned()
}

/// Proves presence again with a passkey and the body `body` in a session whose one method is
/// `first`. Gives the assurance and the fresh assurance after the step-up.
fn passkey_step_up(first: AuthMethod, body: &[u8]) -> (u8, u8) {
    let world = world(SecondFactorRule::NotNecessary);
    let user = world.user(1);
    let token = session_with(&world, user, first);
    let cx = world.cx_with_token(&token);
    let input = ReauthenticateInput {
        method: FactorKind::Passkey,
    };
    let reply = now_or_never(reauthenticate(&cx, &input, RawInput { body }))
        .unwrap()
        .unwrap();
    let SessionEffect::Issue(issued) = reply.effects.session else {
        panic!("the step-up does not issue the session");
    };
    let cx = world.cx_with_token(issued.token.expose_secret());
    let session = &cx.session().unwrap().session;
    (session.assurance, session.fresh_assurance)
}

#[test]
fn pky_12_ses_5_a_passkey_step_up_with_user_verification_has_assurance_2() {
    for first in [
        AuthMethod::Passkey,
        AuthMethod::Password,
        AuthMethod::EmailLink,
    ] {
        assert_eq!(passkey_step_up(first, VERIFIED), (2, 2), "{first:?}");
    }
}

#[test]
fn pky_12_ses_5_without_user_verification_a_different_method_of_the_session_gives_assurance_2() {
    for first in [
        AuthMethod::Password,
        AuthMethod::EmailLink,
        AuthMethod::Provider,
    ] {
        assert_eq!(passkey_step_up(first, PRESENT), (2, 2), "{first:?}");
    }
}

#[test]
fn pky_12_ses_5_without_user_verification_a_session_of_passkeys_only_gets_assurance_1() {
    assert_eq!(passkey_step_up(AuthMethod::Passkey, PRESENT), (1, 1));
    // A handoff copies a session of a different browser. It is not a different proof here.
    assert_eq!(passkey_step_up(AuthMethod::Handoff, PRESENT), (1, 1));
}

#[test]
fn pky_12_ses_5_the_step_up_list_has_the_passkey_of_the_user() {
    use pqauth_core::contracts::StepUpMethod;
    use pqauth_core::route::Requirement;
    use pqauth_core::step_up::step_up_methods;
    let world = world(SecondFactorRule::NotNecessary);
    let user = world.user(1);
    let cx = world.cx(Caller::default());
    for requirement in [Requirement::FreshSession, Requirement::FreshSecondFactor] {
        let listed = now_or_never(step_up_methods(&cx, user, requirement))
            .unwrap()
            .unwrap();
        assert!(listed.contains(&StepUpMethod::Passkey), "{listed:?}");
    }
}
