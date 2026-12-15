//! The rules of the kernel for the confirmation of a provider sign-in that a feature or a gate
//! cannot change (SES-12, TFA-1, TFA-5).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod world;

use std::sync::Arc;

use pqauth_core::challenge::ChallengeStore as _;
use pqauth_core::contracts::{Authenticated, Contracts, FactorKind, GateDecision, SignInGate};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::operation::OperationId;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::session::{AuthMethod, SessionConfig, Strength};
use pqauth_core::sign_in::{SignInOutcome, VerifyChallengeInput, verify_challenge};
use pqauth_core::{AuthError, Caller, Cx, ErrorCode, Transport};
use pqauth_testkit::now_or_never;
use pqauth_types::{ChallengeId, UserId};
use world::{TwoFactor, World, caller_with_binding};

fn confirming() -> SessionConfig {
    let mut config = SessionConfig::default();
    config.confirm_provider_sign_in = true;
    config
}

fn provider(user: UserId) -> Authenticated {
    Authenticated::new(user).method(AuthMethod::Provider, Strength::Classical)
}

fn methods(outcome: Result<SignInOutcome, AuthError>) -> Vec<FactorKind> {
    match outcome.unwrap() {
        SignInOutcome::ChallengeRequired { methods, .. } => methods,
        _ => Vec::new(),
    }
}

/// Starts a sign-in of a provider that answers with a form.
fn pending(world: &World, user: UserId) -> (ChallengeId, String) {
    let cx = world.cx(Caller::default());
    match world.complete(&cx, provider(user).cross_site(true)) {
        Ok(SignInOutcome::ChallengeRequired {
            challenge,
            binding,
            methods,
            trust_device_available,
            ..
        }) => {
            assert_eq!(methods, [FactorKind::ProviderSignIn]);
            // TFA-5: the option is only for the answer to a second factor.
            assert!(!trust_device_available);
            (challenge, binding.expose_secret().to_owned())
        }
        other => panic!("{other:?}"),
    }
}

fn complete(world: &World, caller: Caller, id: ChallengeId) -> Result<(), ErrorCode> {
    let input = VerifyChallengeInput {
        method: FactorKind::ProviderSignIn,
        token: None,
        trust_device: false,
    };
    let cx = world.cx(caller);
    let reply = verify_challenge(&cx, id, &input, RawInput { body: b"{}" });
    let reply = now_or_never(reply).unwrap();
    reply.map(|_| ()).map_err(|error| error.code())
}

#[test]
fn ses_12_the_default_of_an_attempt_is_not_exempt() {
    let world = World::with(|builder| builder.sessions(confirming()));
    let cx = world.cx(Caller::default());
    let outcome = world.complete(&cx, provider(world.user(1)));
    assert_eq!(methods(outcome), [FactorKind::DeviceConfirmation]);
}

#[test]
fn ses_12_ses_10_the_marks_of_a_provider_sign_in_do_not_change_a_password_sign_in() {
    for config in [SessionConfig::default(), confirming()] {
        let world = World::with(|builder| builder.sessions(config));
        let cx = world.cx(Caller::default());
        let attempt = Authenticated::new(world.user(1));
        for attempt in [attempt.clone().new_account(true), attempt.cross_site(true)] {
            let outcome = world.complete(&cx, attempt);
            assert_eq!(methods(outcome), [FactorKind::DeviceConfirmation]);
        }
    }
}

#[test]
fn ses_12_without_the_setting_the_marks_have_no_effect() {
    let world = World::new();
    let cx = world.cx(Caller::default());
    let outcome = world.complete(&cx, provider(world.user(1)).cross_site(true));
    assert!(matches!(outcome, Ok(SignInOutcome::Complete(_))));
}

#[test]
fn ses_12_tfa_5_the_challenge_of_a_form_provider_does_not_give_the_skip_option() {
    let world = World::with(|builder| builder.sessions(confirming()).feature(TwoFactor));
    pending(&world, world.user(1));
}

#[test]
fn ses_12_a_client_that_is_not_a_browser_cannot_complete_the_challenge() {
    let world = World::with(|builder| builder.sessions(confirming()));
    let user = world.user(1);
    let (id, binding) = pending(&world, user);
    let caller = Caller {
        transport: Transport::Body,
        ..caller_with_binding(&binding)
    };
    assert_eq!(
        complete(&world, caller, id),
        Err(ErrorCode::HandoffRequired)
    );
    // The refusal does not consume the challenge.
    let row = world.ports.store.challenge(id).unwrap();
    assert_eq!(row.consumed_at, None);
    assert_eq!(complete(&world, caller_with_binding(&binding), id), Ok(()));
}

/// A gate that asks for the method of a form provider, alone or with a second factor.
struct WrongGate(Vec<FactorKind>);

impl SignInGate for WrongGate {
    fn check<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _attempt: &'a Authenticated,
    ) -> BoxFuture<'a, Result<GateDecision, AuthError>> {
        Box::pin(async { Ok(GateDecision::Challenge(self.0.clone())) })
    }
}

struct WrongFeature(Vec<FactorKind>);

impl Feature for WrongFeature {
    fn id(&self) -> FeatureId {
        FeatureId::TwoFactor
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.sign_in_gate(Arc::new(WrongGate(self.0.clone())));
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

#[test]
fn ses_12_tfa_1_a_gate_cannot_ask_for_the_method_of_a_form_provider() {
    for kinds in [
        vec![FactorKind::ProviderSignIn],
        vec![FactorKind::Totp, FactorKind::ProviderSignIn],
    ] {
        let world = World::with(|builder| builder.feature(WrongFeature(kinds)));
        let cx = world.cx(Caller::default());
        let outcome = world.complete(&cx, provider(world.user(1)));
        assert_eq!(outcome.unwrap_err().code(), ErrorCode::Internal);
        assert_eq!(world.ports.store.challenges().len(), 0);
    }
}

#[test]
fn ses_12_tfa_1_a_challenge_with_a_second_factor_in_its_list_never_accepts_the_method() {
    let world = World::with(|builder| builder.sessions(confirming()));
    let user = world.user(1);
    let (first, binding) = pending(&world, user);
    let store = &world.ports.store;
    let found = now_or_never(store.find_pending_sign_in(first)).unwrap();
    let (mut challenge, mut row) = found.unwrap().unwrap();
    challenge.id = ChallengeId::new(world.now(), [9; 10]).unwrap();
    row.factors = vec![FactorKind::Totp, FactorKind::ProviderSignIn];
    now_or_never(store.create_pending_sign_in(&challenge, &row))
        .unwrap()
        .unwrap();
    assert_eq!(
        complete(&world, caller_with_binding(&binding), challenge.id),
        Err(ErrorCode::ValidationFailed)
    );
    assert_eq!(store.challenge(challenge.id).unwrap().consumed_at, None);
    assert_eq!(store.session_count(user), 0);
}
