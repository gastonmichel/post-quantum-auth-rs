//! The kernel part of a passkey as a second factor (PKY-12): the method and the strength of an
//! answer, the assurance, the strict rule and the limits.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod world;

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
use pqauth_core::sessions::session_methods;
use pqauth_core::sign_in::{SignInOutcome, VerifyChallengeInput, verify_challenge};
use pqauth_core::{AuthError, Caller, Cx, ErrorCode};
use pqauth_testkit::now_or_never;
use pqauth_types::{ChallengeId, UserId};
use world::{World, caller_with_binding};

/// The answer that the fake passkey verifier accepts with user verification.
const VERIFIED: &[u8] = b"verified";
/// The answer that the fake passkey verifier accepts with no user verification.
const PRESENT: &[u8] = b"present";

/// A fake feature: its gate asks each user for a passkey, its verifier accepts [`VERIFIED`] and
/// [`PRESENT`], and it gives `rule` for each user.
struct PasskeyFactor(SecondFactorRule);

struct AskPasskey;

impl SignInGate for AskPasskey {
    fn check<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _attempt: &'a Authenticated,
    ) -> BoxFuture<'a, Result<GateDecision, AuthError>> {
        Box::pin(async { Ok(GateDecision::Challenge(vec![FactorKind::Passkey])) })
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
        Box::pin(async move { self.verify_answer(cx, user, challenge, answer).await.map(|_| ()) })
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
                _ => Err(AuthError::new(ErrorCode::InvalidCredentials)),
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
            assert_eq!(methods, [FactorKind::Passkey]);
            (challenge, binding.expose_secret().to_owned())
        }
        other => panic!("{other:?}"),
    }
}

/// Answers the challenge `id` with a passkey and the body `body`. Gives the session token, or
/// the error.
fn answer(world: &World, (id, binding): (ChallengeId, &str), body: &[u8]) -> Result<String, ErrorCode> {
    let cx = world.cx(caller_with_binding(binding));
    let input = VerifyChallengeInput {
        method: FactorKind::Passkey,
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
        let methods = now_or_never(session_methods(&cx, resolved)).unwrap().unwrap();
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
    for rule in [SecondFactorRule::Necessary, SecondFactorRule::NecessaryNotMailbox] {
        let world = world(rule);
        let user = world.user(1);
        let (id, binding) = pending(&world, user);
        let token = answer(&world, (id, &binding), PRESENT);
        assert!(token.is_ok(), "{rule:?}: {token:?}");
        assert_eq!(world.ports.store.session_count(user), 1);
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
