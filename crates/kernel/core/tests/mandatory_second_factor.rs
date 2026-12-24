//! The rule "a second factor is necessary" in the kernel (TFA-8): the strictest rule, each path
//! that makes a session, and the challenge with the method `totp_enrollment`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod world;

use core::time::Duration;
use std::sync::Arc;

use pqauth_core::contracts::{
    Authenticated, Contracts, FactorKind, FactorVerifier, GateDecision, SecondFactorRequirement,
    SecondFactorRule, SecondFactorStatus, SignInGate, second_factor_rule,
};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::operation::{OperationId, SessionEffect};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::session::{AuthMethod, MethodRecord, Session, SessionConfig, Strength};
use pqauth_core::sessions::copy_session;
use pqauth_core::sign_in::{
    SignInOutcome, VerifyChallengeInput, skips_second_factor, verify_challenge,
};
use pqauth_core::{AuthError, Caller, Cx, ErrorCode};
use pqauth_testkit::{TestPorts, fixtures, now_or_never};
use pqauth_types::{ChallengeId, Secret, UserId};
use world::{World, caller_with_binding};

use SecondFactorRule::{Necessary, NecessaryNotMailbox, NotNecessary};

/// A feature that gives the same rule for each user, as the admin feature does for an
/// administrator. With `None`, the rule cannot be read.
struct Rule(FeatureId, Option<SecondFactorRule>);

impl SecondFactorRequirement for Rule {
    fn rule<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<SecondFactorRule, AuthError>> {
        Box::pin(async { self.1.ok_or_else(|| AuthError::new(ErrorCode::Unavailable)) })
    }
}

impl Feature for Rule {
    fn id(&self) -> FeatureId {
        self.0
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.second_factor_requirement(Arc::new(Rule(self.0, self.1)));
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

fn rule(rule: SecondFactorRule) -> Rule {
    Rule(FeatureId::Admin, Some(rule))
}

/// The second factors that each user has.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Has {
    /// No second factor, and no email code.
    Nothing,
    /// The email code (TFA-6).
    EmailCode,
    /// An active TOTP factor.
    Totp,
    /// An active TOTP factor, and a gate that also gives the email code.
    Both,
}

/// A feature with the gate and the verifiers of a second factor. The gate does not read the
/// rule of TFA-8.
#[derive(Clone, Copy)]
struct Factors(Has);

impl SignInGate for Factors {
    fn check<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        attempt: &'a Authenticated,
    ) -> BoxFuture<'a, Result<GateDecision, AuthError>> {
        Box::pin(async {
            let first = matches!(attempt.method, AuthMethod::Password | AuthMethod::Provider);
            let skips = skips_second_factor(cx, attempt.user_id).await?;
            Ok(match self.0 {
                Has::Nothing => GateDecision::Permit,
                Has::EmailCode if !first => GateDecision::Permit,
                Has::EmailCode if attempt.confirmed_by_link => GateDecision::ConfirmedByLink,
                _ if skips => GateDecision::Permit,
                Has::EmailCode => GateDecision::Challenge(vec![FactorKind::EmailCode]),
                Has::Totp => GateDecision::Challenge(vec![FactorKind::Totp]),
                Has::Both => GateDecision::Challenge(vec![FactorKind::Totp, FactorKind::EmailCode]),
            })
        })
    }
}

impl SecondFactorStatus for Factors {
    fn has_second_factor<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async { Ok(matches!(self.0, Has::Totp | Has::Both)) })
    }
}

/// A verifier that accepts each answer.
struct Accepts(FactorKind);

impl FactorVerifier for Accepts {
    fn kind(&self) -> FactorKind {
        self.0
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

impl Feature for Factors {
    fn id(&self) -> FeatureId {
        FeatureId::TwoFactor
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.sign_in_gate(Arc::new(*self));
        reg.second_factor_status(Arc::new(*self));
        if matches!(self.0, Has::Totp | Has::Both) {
            reg.factor_verifier(Arc::new(Accepts(FactorKind::Totp)));
        }
        if matches!(self.0, Has::EmailCode | Has::Both) {
            reg.factor_verifier(Arc::new(Accepts(FactorKind::EmailCode)));
        }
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

/// A world with the rule `value`, where each user has the factors `has`.
fn world(value: SecondFactorRule, has: Has) -> World {
    on_ports(TestPorts::new(), value, has)
}

/// Does the work of [`world`] on the fake ports `ports`. The clock moves, because two worlds
/// with the same ports have the same entropy, and an identifier has the time.
fn on_ports(ports: TestPorts, value: SecondFactorRule, has: Has) -> World {
    ports.clock.advance(Duration::from_secs(1));
    let mut sessions = SessionConfig::default();
    sessions.confirm_provider_sign_in = true;
    World::with_ports(ports, |builder| {
        builder
            .sessions(sessions)
            .feature(Factors(has))
            .feature(rule(value))
    })
}

/// The result of a sign-in: a session, or the next challenge.
#[derive(Debug)]
enum Step {
    Session(Vec<AuthMethod>, u8, Option<String>),
    Challenge(Vec<FactorKind>, ChallengeId, String, bool),
}

impl Step {
    fn of(outcome: SignInOutcome) -> Self {
        match outcome {
            SignInOutcome::Complete(issued) => Self::Session(
                issued.methods,
                issued.assurance,
                issued.device.map(|token| token.expose_secret().to_owned()),
            ),
            SignInOutcome::ChallengeRequired {
                challenge,
                binding,
                methods,
                trust_device_available,
                ..
            } => Self::Challenge(
                methods,
                challenge,
                binding.expose_secret().to_owned(),
                trust_device_available,
            ),
            other => panic!("{other:?}"),
        }
    }

    #[track_caller]
    fn session(self) -> (Vec<AuthMethod>, u8) {
        match self {
            Self::Session(methods, assurance, _) => (methods, assurance),
            other @ Self::Challenge(..) => panic!("the sign-in did not complete: {other:?}"),
        }
    }

    #[track_caller]
    fn challenge(self) -> (Vec<FactorKind>, ChallengeId, String) {
        match self {
            Self::Challenge(methods, id, binding, _) => (methods, id, binding),
            other @ Self::Session(..) => panic!("the sign-in gave a session: {other:?}"),
        }
    }
}

fn password(user: UserId) -> Authenticated {
    Authenticated::new(user)
}

fn provider(user: UserId) -> Authenticated {
    Authenticated::new(user).method(AuthMethod::Provider, Strength::Classical)
}

fn link(user: UserId) -> Authenticated {
    Authenticated::new(user).method(AuthMethod::EmailLink, Strength::Symmetric)
}

fn code(user: UserId) -> Authenticated {
    Authenticated::new(user).method(AuthMethod::EmailCode, Strength::Symmetric)
}

fn sign_in_as(world: &World, caller: Caller, attempt: Authenticated) -> Result<Step, ErrorCode> {
    world
        .complete(&world.cx(caller), attempt)
        .map(Step::of)
        .map_err(|error| error.code())
}

/// Answers the challenge `id`. `token` is the token of a confirmation link.
fn answer(
    world: &World,
    (id, binding): (ChallengeId, &str),
    method: FactorKind,
    token: Option<String>,
    trust_device: bool,
) -> Result<Step, ErrorCode> {
    let input = VerifyChallengeInput {
        method,
        token,
        trust_device,
    };
    let cx = world.cx(caller_with_binding(binding));
    let body = RawInput {
        body: world::GOOD_CODE,
    };
    let reply = now_or_never(verify_challenge(&cx, id, &input, body)).unwrap();
    let reply = reply.map_err(|error| error.code())?;
    if let SessionEffect::Issue(issued) = reply.effects.session {
        let state = &reply.effects.client_state;
        let device = state.iter().find(|state| state.name.ends_with("device"));
        let device = device.and_then(|state| state.value.clone());
        return Ok(Step::Session(issued.methods, issued.assurance, device));
    }
    let binding = reply.effects.client_state.first().unwrap().value.clone();
    let challenge = reply.body.challenge.unwrap();
    Ok(Step::Challenge(
        challenge.methods,
        challenge.id,
        binding.unwrap(),
        challenge.trust_device_available,
    ))
}

/// Signs in with `attempt` on an unknown browser, and opens the confirmation link there.
fn confirmed(world: &World, attempt: Authenticated) -> Result<Step, ErrorCode> {
    let outcome = sign_in_as(world, Caller::default(), attempt)?;
    let (methods, id, binding) = outcome.challenge();
    assert_eq!(methods, [FactorKind::DeviceConfirmation]);
    while world.ports.spawner.run_until_idle() > 0 {}
    let messages = world.ports.outbox.messages();
    let Some(OutboundEmail::DeviceConfirmation(message)) = messages.last() else {
        panic!("{messages:?}");
    };
    let token = message.link.split_once("&token=").unwrap().1.to_owned();
    let method = FactorKind::DeviceConfirmation;
    answer(world, (id, &binding), method, Some(token), false)
}

/// A caller in the browser with the known-device token `device`.
fn known(device: &str) -> Caller {
    Caller {
        known_device: Some(Secret::new(device.to_owned())),
        ..Caller::default()
    }
}

#[test]
fn tfa_8_the_strictest_rule_of_all_features_applies() {
    let value = |rules: &[SecondFactorRule]| {
        let features = [FeatureId::Admin, FeatureId::Organizations];
        let world = World::with(|builder| {
            rules
                .iter()
                .zip(features)
                .fold(builder, |builder, (rule, id)| {
                    builder.feature(Rule(id, Some(*rule)))
                })
        });
        let cx = world.cx(Caller::default());
        now_or_never(second_factor_rule(&cx, fixtures::user_id(1)))
            .unwrap()
            .unwrap()
    };
    assert_eq!(value(&[]), NotNecessary);
    assert_eq!(value(&[NotNecessary, Necessary]), Necessary);
    assert_eq!(
        value(&[NecessaryNotMailbox, Necessary]),
        NecessaryNotMailbox
    );
    assert_eq!(
        value(&[Necessary, NecessaryNotMailbox]),
        NecessaryNotMailbox
    );
}

#[test]
fn tfa_8_a_user_with_no_factor_must_enroll_and_gets_no_session() {
    for value in [Necessary, NecessaryNotMailbox] {
        let world = world(value, Has::Nothing);
        let user = world.user(1);
        for attempt in [link(user), code(user), provider(user).new_account(true)] {
            let step = sign_in_as(&world, Caller::default(), attempt).unwrap();
            let Step::Challenge(methods, _, _, trust_device) = step else {
                panic!("{step:?}");
            };
            assert_eq!(methods, [FactorKind::TotpEnrollment]);
            // TFA-5: the change of the factor ends each skip. Thus there is no option.
            assert!(!trust_device);
        }
        for attempt in [password(user), provider(user)] {
            let (methods, ..) = confirmed(&world, attempt).unwrap().challenge();
            assert_eq!(methods, [FactorKind::TotpEnrollment]);
        }
        assert_eq!(world.ports.store.session_count(user), 0);
    }
}

#[test]
fn tfa_8_with_no_rule_nothing_changes() {
    let world = world(NotNecessary, Has::Nothing);
    let user = world.user(1);
    let step = sign_in_as(&world, Caller::default(), link(user)).unwrap();
    assert_eq!(step.session(), (vec![AuthMethod::EmailLink], 1));
    let step = confirmed(&world, password(user)).unwrap();
    assert_eq!(step.session(), (vec![AuthMethod::Password], 1));
}

#[test]
fn tfa_8_a_rule_that_cannot_be_read_refuses_the_sign_in() {
    for has in [Has::Nothing, Has::Totp] {
        let ports = TestPorts::new();
        let started = on_ports(ports.clone(), Necessary, has);
        let user = started.user(1);
        let open = sign_in_as(&started, Caller::default(), link(user)).unwrap();
        let (_, id, binding) = open.challenge();
        let broken = World::with_ports(ports, |builder| {
            builder
                .feature(Factors(has))
                .feature(rule(NotNecessary))
                .feature(Rule(FeatureId::Organizations, None))
        });
        let refused = sign_in_as(&broken, Caller::default(), link(user));
        assert_eq!(refused.unwrap_err(), ErrorCode::Unavailable);
        if has == Has::Totp {
            let refused = answer(&broken, (id, &binding), FactorKind::Totp, None, false);
            assert_eq!(refused.unwrap_err(), ErrorCode::Unavailable);
            // The error comes before the answer counts and before the claim.
            let step = answer(&started, (id, &binding), FactorKind::Totp, None, false);
            assert_eq!(step.unwrap().session().1, 2);
        }
    }
}

#[test]
fn tfa_8_ses_10_the_confirmation_of_an_unknown_browser_comes_before_the_enrollment() {
    let world = world(NecessaryNotMailbox, Has::Nothing);
    let user = world.user(1);
    let step = sign_in_as(&world, Caller::default(), password(user)).unwrap();
    assert_eq!(step.challenge().0, [FactorKind::DeviceConfirmation]);
}

#[test]
fn tfa_8_a_user_with_totp_answers_the_usual_challenge() {
    for value in [Necessary, NecessaryNotMailbox] {
        let world = world(value, Has::Totp);
        let user = world.user(1);
        let step = sign_in_as(&world, Caller::default(), link(user)).unwrap();
        let (methods, id, binding) = step.challenge();
        assert_eq!(methods, [FactorKind::Totp]);
        let step = answer(&world, (id, &binding), FactorKind::Totp, None, false);
        let methods = vec![AuthMethod::EmailLink, AuthMethod::Totp];
        assert_eq!(step.unwrap().session(), (methods, 2));
    }
}

#[test]
fn tfa_8_tfa_6_if_the_rule_accepts_the_mailbox_an_email_code_or_a_link_satisfies_it() {
    let world = world(Necessary, Has::EmailCode);
    let user = world.user(1);
    let step = sign_in_as(&world, Caller::default(), provider(user).new_account(true));
    let (methods, id, binding) = step.unwrap().challenge();
    assert_eq!(methods, [FactorKind::EmailCode]);
    let step = answer(&world, (id, &binding), FactorKind::EmailCode, None, false);
    let methods = vec![AuthMethod::Provider, AuthMethod::EmailCode];
    assert_eq!(step.unwrap().session(), (methods, 2));
    let step = confirmed(&world, password(user)).unwrap();
    let methods = vec![AuthMethod::Password, AuthMethod::EmailLink];
    assert_eq!(step.session(), (methods, 2));
}

#[test]
fn tfa_8_ses_4_after_a_sign_in_with_the_mailbox_the_mailbox_is_not_a_second_factor() {
    let world = world(Necessary, Has::EmailCode);
    let user = world.user(1);
    for attempt in [link(user), code(user)] {
        let step = sign_in_as(&world, Caller::default(), attempt).unwrap();
        assert_eq!(step.challenge().0, [FactorKind::TotpEnrollment]);
    }
}

#[test]
fn tfa_8_with_the_strict_rule_the_kernel_never_offers_the_mailbox() {
    let only_mailbox = world(NecessaryNotMailbox, Has::EmailCode);
    let user = only_mailbox.user(1);
    let new = provider(user).new_account(true);
    let step = sign_in_as(&only_mailbox, Caller::default(), new).unwrap();
    assert_eq!(step.challenge().0, [FactorKind::TotpEnrollment]);
    // TFA-6: the gate says that the link is sufficient. The rule does not accept it.
    let step = confirmed(&only_mailbox, password(user)).unwrap();
    assert_eq!(step.challenge().0, [FactorKind::TotpEnrollment]);
    assert_eq!(only_mailbox.ports.store.session_count(user), 0);

    let both = world(NecessaryNotMailbox, Has::Both);
    let user = both.user(1);
    let step = sign_in_as(&both, Caller::default(), link(user)).unwrap();
    assert_eq!(step.challenge().0, [FactorKind::Totp]);
}

#[test]
fn tfa_8_an_email_code_of_an_open_challenge_gives_no_session_after_the_rule_became_strict() {
    let ports = TestPorts::new();
    let before = on_ports(ports.clone(), NotNecessary, Has::EmailCode);
    let user = before.user(1);
    let new = provider(user).new_account(true);
    let step = sign_in_as(&before, Caller::default(), new).unwrap();
    let (_, id, binding) = step.challenge();
    let after = on_ports(ports, NecessaryNotMailbox, Has::EmailCode);
    let step = answer(&after, (id, &binding), FactorKind::EmailCode, None, true);
    assert_eq!(step.unwrap().challenge().0, [FactorKind::TotpEnrollment]);
    assert_eq!(after.ports.store.session_count(user), 0);
}

/// Signs the user in with a provider and the second factor `method`, and skips the second
/// factor on this browser (TFA-5). Gives the known-device token.
fn skipping(world: &World, user: UserId, method: FactorKind) -> String {
    let new = provider(user).new_account(true);
    let step = sign_in_as(world, Caller::default(), new).unwrap();
    let (_, id, binding) = step.challenge();
    let step = answer(world, (id, &binding), method, None, true).unwrap();
    let Step::Session(_, _, Some(device)) = step else {
        panic!("{step:?}");
    };
    device
}

#[test]
fn tfa_8_tfa_5_a_skip_stays_valid_for_the_factor_that_the_rule_accepts() {
    for (value, has, method) in [
        (Necessary, Has::Totp, FactorKind::Totp),
        (NecessaryNotMailbox, Has::Totp, FactorKind::Totp),
        (Necessary, Has::EmailCode, FactorKind::EmailCode),
    ] {
        let world = world(value, has);
        let user = world.user(1);
        let device = skipping(&world, user, method);
        let step = sign_in_as(&world, known(&device), password(user)).unwrap();
        assert_eq!(step.session(), (vec![AuthMethod::Password], 1));
    }
}

#[test]
fn tfa_8_tfa_5_a_skip_of_the_mailbox_does_not_satisfy_the_strict_rule_or_a_mailbox_sign_in() {
    let ports = TestPorts::new();
    let before = on_ports(ports.clone(), Necessary, Has::EmailCode);
    let user = before.user(1);
    let device = skipping(&before, user, FactorKind::EmailCode);
    // SES-4: the first factor is the mailbox. Thus the email code is not a second factor.
    let step = sign_in_as(&before, known(&device), link(user)).unwrap();
    assert_eq!(step.challenge().0, [FactorKind::TotpEnrollment]);
    // TFA-6: the application disabled the email code.
    let disabled = on_ports(ports.clone(), Necessary, Has::Nothing);
    let step = sign_in_as(&disabled, known(&device), password(user)).unwrap();
    assert_eq!(step.challenge().0, [FactorKind::TotpEnrollment]);
    let strict = on_ports(ports, NecessaryNotMailbox, Has::EmailCode);
    let step = sign_in_as(&strict, known(&device), password(user)).unwrap();
    assert_eq!(step.challenge().0, [FactorKind::TotpEnrollment]);
}

/// A gate that asks for `totp_enrollment`.
struct WrongGate;

impl SignInGate for WrongGate {
    fn check<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _attempt: &'a Authenticated,
    ) -> BoxFuture<'a, Result<GateDecision, AuthError>> {
        Box::pin(async { Ok(GateDecision::Challenge(vec![FactorKind::TotpEnrollment])) })
    }
}

impl Feature for WrongGate {
    fn id(&self) -> FeatureId {
        FeatureId::Admin
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.sign_in_gate(Arc::new(WrongGate));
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
fn tfa_8_only_the_kernel_starts_a_challenge_for_an_enrollment() {
    let world = World::with(|builder| builder.feature(WrongGate));
    let user = world.user(1);
    let refused = sign_in_as(&world, Caller::default(), link(user));
    assert_eq!(refused.unwrap_err(), ErrorCode::Internal);
}

#[test]
fn tfa_8_the_verify_route_refuses_the_method_totp_enrollment() {
    let world = world(Necessary, Has::Nothing);
    let user = world.user(1);
    let step = sign_in_as(&world, Caller::default(), link(user)).unwrap();
    let (_, id, binding) = step.challenge();
    for method in [FactorKind::TotpEnrollment, FactorKind::Totp] {
        let refused = answer(&world, (id, &binding), method, None, false);
        assert_eq!(refused.unwrap_err(), ErrorCode::ValidationFailed);
    }
    assert_eq!(world.ports.store.session_count(user), 0);
}

/// Copies a session of `user` with the methods `methods` (PWL-7).
fn copied(world: &World, user: UserId, methods: &[AuthMethod]) -> Result<(), ErrorCode> {
    let later = world.now_plus(Duration::from_hours(1));
    let source = Session {
        id: pqauth_types::SessionId::new(world.now(), [9; 10]).unwrap(),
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
    };
    let methods: Vec<MethodRecord> = methods
        .iter()
        .map(|method| MethodRecord {
            method: *method,
            strength: Strength::Symmetric,
            at: world.now(),
        })
        .collect();
    let cx = world.cx(Caller::default());
    now_or_never(copy_session(&cx, &source, &methods))
        .unwrap()
        .map(|_| ())
        .map_err(|error| error.code())
}

#[test]
fn tfa_8_pwl_7_a_handoff_gives_no_session_to_a_user_with_no_sufficient_factor() {
    use AuthMethod::{EmailCode, EmailLink, Handoff, Password, Totp};
    let refused = Err(ErrorCode::PermissionDenied);
    for (value, has, methods, expected) in [
        (NotNecessary, Has::Nothing, &[Password][..], Ok(())),
        (Necessary, Has::Nothing, &[Password], refused),
        // PWL-7: the handoff is not a factor.
        (Necessary, Has::Nothing, &[Password, Handoff], refused),
        (Necessary, Has::Nothing, &[Password, Totp], Ok(())),
        (Necessary, Has::Nothing, &[Password, EmailCode], Ok(())),
        (
            NecessaryNotMailbox,
            Has::Nothing,
            &[Password, EmailCode],
            refused,
        ),
        (NecessaryNotMailbox, Has::Nothing, &[Password, Totp], Ok(())),
        // TFA-5: the sign-in of a user with a factor can skip it.
        (NecessaryNotMailbox, Has::Totp, &[Password], Ok(())),
        (Necessary, Has::EmailCode, &[Password], Ok(())),
        (Necessary, Has::EmailCode, &[EmailLink], refused),
        (NecessaryNotMailbox, Has::EmailCode, &[Password], refused),
    ] {
        let world = world(value, has);
        let user = world.user(1);
        let result = copied(&world, user, methods);
        assert_eq!(result, expected, "{value:?} {methods:?}");
    }
    let broken = World::with(|builder| builder.feature(Rule(FeatureId::Admin, None)));
    let user = broken.user(1);
    let error = copied(&broken, user, &[Password, Totp]);
    assert_eq!(error, Err(ErrorCode::Unavailable));
}

fn passkey(user: UserId, user_verified: bool) -> Authenticated {
    Authenticated::new(user)
        .method(AuthMethod::Passkey, Strength::PostQuantum)
        .user_verified(user_verified)
}

#[test]
fn pky_10_tfa_8_a_user_verified_passkey_satisfies_the_rule_necessary() {
    let world = world(Necessary, Has::Nothing);
    let user = world.user(1);
    let step = sign_in_as(&world, Caller::default(), passkey(user, true)).unwrap();
    assert_eq!(step.session(), (vec![AuthMethod::Passkey], 2));
}

#[test]
fn pky_10_tfa_8_a_passkey_without_user_verification_does_not_satisfy_the_rule_necessary() {
    let world = world(Necessary, Has::Nothing);
    let user = world.user(1);
    let step = sign_in_as(&world, Caller::default(), passkey(user, false)).unwrap();
    let (methods, _, _) = step.challenge();
    assert_eq!(methods, [FactorKind::TotpEnrollment]);
}

#[test]
fn pky_10_tfa_8_the_strict_rule_accepts_a_user_verified_passkey() {
    // 2026-12-22: a passkey with user verification does not use the mailbox. Thus it satisfies
    // the strict rule, also for a user with no TOTP factor.
    for has in [Has::Totp, Has::Nothing, Has::EmailCode] {
        let world = world(NecessaryNotMailbox, has);
        let user = world.user(1);
        let step = sign_in_as(&world, Caller::default(), passkey(user, true)).unwrap();
        assert_eq!(step.session(), (vec![AuthMethod::Passkey], 2));
    }
}

#[test]
fn pky_10_tfa_8_the_strict_rule_asks_a_passkey_without_user_verification_for_a_totp_code() {
    let first = world(NecessaryNotMailbox, Has::Totp);
    let user = first.user(1);
    let step = sign_in_as(&first, Caller::default(), passkey(user, false)).unwrap();
    let (methods, id, binding) = step.challenge();
    assert_eq!(methods, [FactorKind::Totp]);
    let step = answer(&first, (id, &binding), FactorKind::Totp, None, false).unwrap();
    let methods = vec![AuthMethod::Passkey, AuthMethod::Totp];
    assert_eq!(step.session(), (methods, 2));
    // With no TOTP factor, the user must enroll one. The strict rule does not offer the email
    // code.
    for has in [Has::Nothing, Has::EmailCode] {
        let other = world(NecessaryNotMailbox, has);
        let user = other.user(1);
        let step = sign_in_as(&other, Caller::default(), passkey(user, false)).unwrap();
        let (methods, _, _) = step.challenge();
        assert_eq!(methods, [FactorKind::TotpEnrollment]);
    }
}

/// Copies a session of `user` at `assurance` with the methods `methods` (PKY-10, PWL-7).
fn copied_at(
    world: &World,
    user: UserId,
    assurance: u8,
    methods: &[AuthMethod],
) -> Result<(), ErrorCode> {
    let later = world.now_plus(Duration::from_hours(1));
    let source = Session {
        id: pqauth_types::SessionId::new(world.now(), [9; 10]).unwrap(),
        user_id: user,
        created_at: world.now(),
        last_seen_at: world.now(),
        idle_expires_at: later,
        absolute_expires_at: later,
        authenticated_at: world.now(),
        assurance,
        fresh_assurance: assurance,
        classical: false,
        persistent: true,
        ip: None,
        user_agent: None,
    };
    let methods: Vec<MethodRecord> = methods
        .iter()
        .map(|method| MethodRecord {
            method: *method,
            strength: Strength::PostQuantum,
            at: world.now(),
        })
        .collect();
    let cx = world.cx(Caller::default());
    let result = now_or_never(copy_session(&cx, &source, &methods)).unwrap();
    result.map(|_| ()).map_err(|error| error.code())
}

#[test]
fn pky_10_tfa_8_a_handoff_from_a_user_verified_passkey_session_satisfies_each_rule() {
    // PKY-10: the session of a passkey with user verification has assurance 2 with one method.
    // 2026-12-22: the strict rule also accepts it.
    for value in [Necessary, NecessaryNotMailbox] {
        let world = world(value, Has::Nothing);
        let user = world.user(1);
        let result = copied_at(&world, user, 2, &[AuthMethod::Passkey]);
        assert_eq!(result, Ok(()), "{value:?}");
    }
}

#[test]
fn pky_10_tfa_8_a_handoff_from_a_passkey_without_user_verification_follows_the_rule() {
    use AuthMethod::{EmailCode, Passkey};
    let refused = Err(ErrorCode::PermissionDenied);
    for (value, assurance, methods, expected) in [
        // Without user verification, the session has assurance 1.
        (Necessary, 1, &[Passkey][..], refused),
        (NecessaryNotMailbox, 1, &[Passkey], refused),
        // PKY-12: each session with a passkey at assurance 2 has a proof that is not the
        // mailbox. Thus the strict rule also accepts it.
        (Necessary, 2, &[Passkey, EmailCode], Ok(())),
        (NecessaryNotMailbox, 2, &[Passkey, EmailCode], Ok(())),
    ] {
        let world = world(value, Has::Nothing);
        let user = world.user(1);
        let result = copied_at(&world, user, assurance, methods);
        assert_eq!(result, expected, "{value:?} {methods:?}");
    }
}
