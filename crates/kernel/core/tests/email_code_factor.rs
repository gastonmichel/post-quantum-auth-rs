//! The rules of the kernel for the email code as a second factor: the confirmation link that is
//! sufficient, the assurance, and the list of the step-up methods (TFA-6, SES-4, SES-5).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod world;

use core::time::Duration;
use std::sync::Arc;

use pqauth_core::contracts::{
    Authenticated, Contracts, FactorKind, FactorVerifier, GateDecision, SecondFactorStatus,
    SignInGate, StepUpMethod,
};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::operation::{OperationId, SessionEffect};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::{Requirement, Route};
use pqauth_core::session::{
    AuthMethod, MethodRecord, Session, SessionConfig, SessionRows, SessionStore as _, Strength,
};
use pqauth_core::sign_in::{SignInOutcome, VerifyChallengeInput, verify_challenge};
use pqauth_core::step_up::step_up_methods;
use pqauth_core::user::User;
use pqauth_core::{AuthError, Caller, Cx, ErrorCode};
use pqauth_crypto::token::{self, TokenKind};
use pqauth_testkit::{FakeEntropy, now_or_never};
use pqauth_types::{ChallengeId, Email, SessionId, UserId};
use world::{TwoFactor, World, caller_with_binding};

/// A feature with the gate and the verifier of an email code.
#[derive(Clone, Copy, Default)]
struct EmailCode {
    /// `true` if each user has an active second factor of a different feature.
    second_factor: bool,
    /// `true` for a gate that always says that the link is sufficient.
    wrong_gate: bool,
}

impl SignInGate for EmailCode {
    fn check<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        attempt: &'a Authenticated,
    ) -> BoxFuture<'a, Result<GateDecision, AuthError>> {
        Box::pin(async {
            let first = matches!(attempt.method, AuthMethod::Password | AuthMethod::Provider);
            Ok(if self.wrong_gate {
                GateDecision::ConfirmedByLink
            } else if self.second_factor || !first {
                GateDecision::Permit
            } else if attempt.confirmed_by_link {
                GateDecision::ConfirmedByLink
            } else {
                GateDecision::Challenge(vec![FactorKind::EmailCode])
            })
        })
    }
}

impl SecondFactorStatus for EmailCode {
    fn has_second_factor<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async { Ok(self.second_factor) })
    }
}

impl FactorVerifier for EmailCode {
    fn kind(&self) -> FactorKind {
        FactorKind::EmailCode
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

impl Feature for EmailCode {
    fn id(&self) -> FeatureId {
        FeatureId::Passwordless
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.sign_in_gate(Arc::new(*self));
        reg.factor_verifier(Arc::new(*self));
        reg.second_factor_status(Arc::new(*self));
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

fn confirming() -> SessionConfig {
    let mut config = SessionConfig::default();
    config.confirm_provider_sign_in = true;
    config
}

fn provider(user: UserId) -> Authenticated {
    Authenticated::new(user).method(AuthMethod::Provider, Strength::Classical)
}

/// A complete sign-in or the methods of the next challenge, with the identifier and the binding
/// of that challenge.
#[derive(Debug)]
enum Reply {
    Session {
        methods: Vec<AuthMethod>,
        assurance: u8,
    },
    Challenge(Vec<FactorKind>, ChallengeId, String),
}

impl Reply {
    fn session(self) -> (Vec<AuthMethod>, u8) {
        match self {
            Self::Session { methods, assurance } => (methods, assurance),
            other @ Self::Challenge(..) => panic!("the sign-in did not complete: {other:?}"),
        }
    }

    fn challenge(self) -> (Vec<FactorKind>, ChallengeId, String) {
        match self {
            Self::Challenge(methods, id, binding) => (methods, id, binding),
            other @ Self::Session { .. } => {
                panic!("the sign-in did not ask for a challenge: {other:?}")
            }
        }
    }
}

fn answer(
    world: &World,
    id: ChallengeId,
    binding: &str,
    method: FactorKind,
    token: Option<String>,
) -> Result<Reply, ErrorCode> {
    let input = VerifyChallengeInput {
        method,
        token,
        trust_device: false,
    };
    let cx = world.cx(caller_with_binding(binding));
    let body = RawInput {
        body: world::GOOD_CODE,
    };
    let reply = now_or_never(verify_challenge(&cx, id, &input, body)).unwrap();
    let reply = reply.map_err(|error| error.code())?;
    if let SessionEffect::Issue(issued) = reply.effects.session {
        return Ok(Reply::Session {
            methods: issued.methods,
            assurance: issued.assurance,
        });
    }
    let binding = reply
        .effects
        .client_state
        .first()
        .unwrap()
        .value
        .clone()
        .unwrap();
    let challenge = reply.body.challenge.unwrap();
    Ok(Reply::Challenge(challenge.methods, challenge.id, binding))
}

/// Starts the sign-in of `attempt` on an unknown browser. Gives the challenge of the device
/// confirmation, its binding and the token of its link.
fn confirmation(world: &World, attempt: Authenticated) -> (ChallengeId, String, String) {
    let outcome = world.complete(&world.cx(Caller::default()), attempt);
    let Ok(SignInOutcome::ChallengeRequired {
        challenge,
        binding,
        methods,
        ..
    }) = outcome
    else {
        panic!("{outcome:?}");
    };
    assert_eq!(methods, [FactorKind::DeviceConfirmation]);
    while world.ports.spawner.run_until_idle() > 0 {}
    let messages = world.ports.outbox.messages();
    let Some(OutboundEmail::DeviceConfirmation(message)) = messages.last() else {
        panic!("{messages:?}");
    };
    let token = message.link.split_once("&token=").unwrap().1.to_owned();
    (challenge, binding.expose_secret().to_owned(), token)
}

/// Signs in with `attempt` on an unknown browser, and opens the confirmation link there.
fn confirmed(world: &World, attempt: Authenticated) -> Result<Reply, ErrorCode> {
    let (id, binding, token) = confirmation(world, attempt);
    let method = FactorKind::DeviceConfirmation;
    answer(world, id, &binding, method, Some(token))
}

#[test]
fn tfa_6_the_confirmation_link_is_the_second_method_and_gives_assurance_2() {
    let world = World::with(|builder| builder.sessions(confirming()).feature(EmailCode::default()));
    let user = world.user(1);
    for (attempt, first) in [
        (Authenticated::new(user), AuthMethod::Password),
        (provider(user), AuthMethod::Provider),
    ] {
        let (methods, assurance) = confirmed(&world, attempt).unwrap().session();
        assert_eq!(methods, [first, AuthMethod::EmailLink]);
        assert_eq!(assurance, 2);
    }
}

#[test]
fn tfa_6_ses_10_with_no_email_code_the_confirmation_link_adds_no_method() {
    let world = World::with(|builder| builder.sessions(confirming()));
    let user = world.user(1);
    for (attempt, first) in [
        (Authenticated::new(user), AuthMethod::Password),
        (provider(user), AuthMethod::Provider),
    ] {
        let (methods, assurance) = confirmed(&world, attempt).unwrap().session();
        assert_eq!(methods, [first]);
        assert_eq!(assurance, 1);
    }
}

#[test]
fn tfa_6_a_user_with_totp_gets_the_totp_challenge_after_the_link_and_the_link_adds_no_method() {
    let email = EmailCode {
        second_factor: true,
        ..EmailCode::default()
    };
    let world = World::with(|builder| {
        let builder = builder.sessions(confirming());
        builder.feature(TwoFactor).feature(email)
    });
    let user = world.user(1);
    for (attempt, first) in [
        (Authenticated::new(user), AuthMethod::Password),
        (provider(user), AuthMethod::Provider),
    ] {
        let (methods, id, binding) = confirmed(&world, attempt).unwrap().challenge();
        assert_eq!(methods, [FactorKind::Totp]);
        let reply = answer(&world, id, &binding, FactorKind::Totp, None);
        let (methods, assurance) = reply.unwrap().session();
        assert_eq!(methods, [first, AuthMethod::Totp]);
        assert_eq!(assurance, 2);
    }
}

#[test]
fn tfa_6_only_the_kernel_says_that_a_link_confirmed_the_sign_in() {
    let world = World::with(|builder| builder.feature(EmailCode::default()));
    let mut attempt = provider(world.user(1));
    assert!(!attempt.confirmed_by_link);
    attempt.confirmed_by_link = true;
    let outcome = world.complete(&world.cx(Caller::default()), attempt);
    let Ok(SignInOutcome::ChallengeRequired { methods, .. }) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(methods, [FactorKind::EmailCode]);
}

#[test]
fn tfa_6_a_gate_cannot_say_that_a_link_is_sufficient_with_no_link() {
    let gate = EmailCode {
        wrong_gate: true,
        ..EmailCode::default()
    };
    let world = World::with(|builder| builder.feature(gate));
    let attempt = provider(world.user(1));
    let error = world
        .complete(&world.cx(Caller::default()), attempt)
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::Internal);
}

#[test]
fn tfa_6_a_link_to_an_earlier_address_is_not_a_second_factor() {
    let world = World::with(|builder| builder.feature(EmailCode::default()));
    let user = world.user(1);
    let (id, binding, token) = confirmation(&world, Authenticated::new(user));
    world.advance(Duration::from_secs(1));
    // `set_email` also ends the challenge (CRD-6). This rule is the second protection.
    world.ports.store.insert_user(User {
        id: user,
        email: Some(Email::new("new@example.com")),
        email_verified_at: Some(world.now()),
        name: None,
    });
    let method = FactorKind::DeviceConfirmation;
    let reply = answer(&world, id, &binding, method, Some(token)).unwrap();
    assert_eq!(reply.challenge().0, [FactorKind::EmailCode]);
}

/// Gives the step-up methods of the user 1 in a session whose first method is `first`.
fn listed(feature: EmailCode, first: AuthMethod, requirement: Requirement) -> Vec<StepUpMethod> {
    let world = World::with(|builder| builder.feature(feature));
    let user = world.user(1);
    let token = token::generate(TokenKind::Session, &FakeEntropy::with_seed(9)).unwrap();
    let later = world.now_plus(Duration::from_hours(1));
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
            strength: Strength::Symmetric,
            at: world.now(),
        }],
    };
    now_or_never(world.ports.store.create_session(&rows))
        .unwrap()
        .unwrap();
    let cx = world.cx_with_token(token.expose_secret());
    now_or_never(step_up_methods(&cx, user, requirement))
        .unwrap()
        .unwrap()
}

#[test]
fn tfa_6_ses_5_the_list_has_the_email_code_only_after_a_password_or_a_provider() {
    let feature = EmailCode::default();
    for requirement in [Requirement::FreshSession, Requirement::FreshSecondFactor] {
        for first in [AuthMethod::Password, AuthMethod::Provider] {
            let list = listed(feature, first, requirement);
            assert_eq!(list, [StepUpMethod::EmailCode], "{first:?}");
        }
        for first in [AuthMethod::EmailLink, AuthMethod::EmailCode] {
            assert_eq!(listed(feature, first, requirement), [], "{first:?}");
        }
    }
    assert_eq!(StepUpMethod::EmailCode.as_str(), "email_code");
}

#[test]
fn tfa_6_ses_5_the_list_has_no_email_code_for_a_user_with_totp() {
    let feature = EmailCode {
        second_factor: true,
        ..EmailCode::default()
    };
    let list = listed(feature, AuthMethod::Password, Requirement::FreshSession);
    assert_eq!(list, []);
}

#[test]
fn tfa_6_ses_5_the_list_has_no_email_code_with_no_session() {
    let world = World::with(|builder| builder.feature(EmailCode::default()));
    let cx = world.cx(Caller::default());
    let list = step_up_methods(&cx, world.user(1), Requirement::FreshSession);
    assert_eq!(now_or_never(list).unwrap().unwrap(), []);
}
