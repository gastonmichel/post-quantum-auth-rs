//! The option "this was not me" for a sign-in through a provider (SES-12, SES-11, ARC-5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::sync::{Arc, Mutex};

use pqauth_core::challenge::ChallengeStore as _;
use pqauth_core::contracts::{
    Authenticated, Contracts, CredentialLock, FactorKind, IdentityUnlink, KernelEvent,
};
use pqauth_core::devices::{DenySignInInput, deny_sign_in};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::operation::{OperationId, SessionEffect};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::session::{AuthMethod, SessionConfig, Strength};
use pqauth_core::sign_in::{SignInOutcome, VerifyChallengeInput, sign_in_reply, verify_challenge};
use pqauth_core::{Auth, AuthError, Caller, Cx, ErrorCode};
use pqauth_testkit::{FakeEntropy, MemoryKeyValue, MemoryStore, TestPorts, fixtures, now_or_never};
use pqauth_types::{ChallengeId, IdentityId, Secret, Timestamp, UserId};
use world::{EventLog, GOOD_CODE, Listening, TwoFactor, World, caller_with_binding};

/// What the two contracts saw.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Call {
    /// The kernel locked the credentials of the user.
    Lock(UserId),
    /// The kernel unlinked the identity. The numbers are the count of the sessions and of the
    /// open challenges of the user at that time.
    Unlink(UserId, IdentityId, usize, usize),
}

/// The contracts of a provider feature. The first `fail` calls of the unlink fail.
struct Recorder {
    calls: Mutex<Vec<Call>>,
    fail: Mutex<u32>,
    store: MemoryStore,
}

impl Recorder {
    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }
}

impl CredentialLock for Recorder {
    fn lock<'a>(&'a self, _cx: &'a Cx<'a>, user: UserId) -> BoxFuture<'a, Result<(), AuthError>> {
        self.calls.lock().unwrap().push(Call::Lock(user));
        Box::pin(async { Ok(()) })
    }
}

impl IdentityUnlink for Recorder {
    fn unlink<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        user: UserId,
        identity: IdentityId,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        let call = Call::Unlink(
            user,
            identity,
            self.store.session_count(user),
            open(&self.store, user),
        );
        self.calls.lock().unwrap().push(call);
        let mut fail = self.fail.lock().unwrap();
        let failed = *fail > 0;
        *fail = fail.saturating_sub(1);
        Box::pin(async move {
            if failed {
                return Err(AuthError::new(ErrorCode::Unavailable));
            }
            Ok(())
        })
    }
}

/// A feature that registers the contracts. With `unlink` false, it registers only the lock.
struct Provider {
    recorder: Arc<Recorder>,
    unlink: bool,
}

impl Feature for Provider {
    fn id(&self) -> FeatureId {
        FeatureId::OAuthClient
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.credential_lock(self.recorder.clone());
        if self.unlink {
            reg.identity_unlink(self.recorder.clone());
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

struct Test {
    world: World,
    recorder: Arc<Recorder>,
    log: Arc<EventLog>,
    user: UserId,
}

fn confirming() -> SessionConfig {
    let mut config = SessionConfig::default();
    config.confirm_provider_sign_in = true;
    config
}

impl Test {
    fn new() -> Self {
        Self::with(true, false)
    }

    fn with(unlink: bool, second_factor: bool) -> Self {
        let ports = TestPorts::new();
        let recorder = Arc::new(Recorder {
            calls: Mutex::default(),
            fail: Mutex::new(0),
            store: ports.store.clone(),
        });
        let log = Arc::new(EventLog::default());
        let provider = Provider {
            recorder: Arc::clone(&recorder),
            unlink,
        };
        let listening = Listening(Arc::clone(&log));
        let world = World::with_ports(ports, |builder| {
            let builder = builder.sessions(confirming());
            let builder = builder.feature(provider).feature(listening);
            if second_factor {
                builder.feature(TwoFactor)
            } else {
                builder
            }
        });
        let user = world.user(1);
        Self {
            world,
            recorder,
            log,
            user,
        }
    }

    /// Starts a sign-in through the provider on an unknown browser.
    fn sign_in(&self, cross_site: bool) -> (ChallengeId, String) {
        let attempt = Authenticated::new(self.user)
            .method(AuthMethod::Provider, Strength::Classical)
            .identity(identity())
            .cross_site(cross_site);
        self.start(attempt)
    }

    fn start(&self, attempt: Authenticated) -> (ChallengeId, String) {
        let cx = self.world.cx(Caller::default());
        match self.world.complete(&cx, attempt) {
            Ok(SignInOutcome::ChallengeRequired {
                challenge, binding, ..
            }) => (challenge, binding.expose_secret().to_owned()),
            other => panic!("{other:?}"),
        }
    }

    /// Answers a challenge. Gives the next challenge, or `None` after a complete sign-in.
    fn answer(
        &self,
        (id, binding): &(ChallengeId, String),
        method: FactorKind,
        token: Option<String>,
    ) -> Option<(ChallengeId, String)> {
        let cx = self.world.cx(caller_with_binding(binding));
        let input = VerifyChallengeInput {
            method,
            token,
            trust_device: false,
        };
        let answer = RawInput { body: GOOD_CODE };
        let reply = now_or_never(verify_challenge(&cx, *id, &input, answer));
        let reply = reply.unwrap().unwrap();
        if matches!(reply.effects.session, SessionEffect::Issue(_)) {
            return None;
        }
        let binding = reply.effects.client_state[0].value.clone().unwrap();
        Some((reply.body.challenge.unwrap().id, binding))
    }

    fn messages(&self) -> Vec<OutboundEmail> {
        self.world.ports.spawner.run_until_idle();
        self.world.ports.outbox.messages()
    }

    /// Gives the challenge and the token of the newest confirmation link.
    fn link(&self) -> (ChallengeId, String) {
        let messages = self.messages();
        let Some(OutboundEmail::DeviceConfirmation(message)) = messages.last() else {
            panic!("no confirmation link: {messages:?}");
        };
        let query = message.link.split_once("?challenge=").unwrap().1;
        let (id, token) = query.split_once("&token=").unwrap();
        (id.parse().unwrap(), token.to_owned())
    }

    fn deny(&self, link: &(ChallengeId, String)) -> Result<(), ErrorCode> {
        deny_on(&self.world.auth, link)
    }

    fn stored_identity(&self, id: ChallengeId) -> Option<IdentityId> {
        let store = &self.world.ports.store;
        let found = now_or_never(store.find_pending_sign_in(id)).unwrap();
        found.unwrap().unwrap().1.identity
    }

    fn sessions(&self) -> usize {
        self.world.ports.store.session_count(self.user)
    }

    fn devices(&self) -> usize {
        self.world.ports.store.devices(self.user).len()
    }

    fn denied(&self) -> usize {
        let event = KernelEvent::SignInDenied(self.user);
        let events = self.log.events();
        events.iter().filter(|found| **found == event).count()
    }
}

/// Sends the deny of `id` with the link token to the instance `auth`.
fn deny_on(auth: &Auth, (id, token): &(ChallengeId, String)) -> Result<(), ErrorCode> {
    let cx = Cx::new(auth, Caller::default());
    let token = token.clone();
    let reply = now_or_never(deny_sign_in(&cx, *id, &DenySignInInput { token }));
    reply.unwrap().map(|_| ()).map_err(|error| error.code())
}

/// Gives the count of the challenges of `user` that no caller consumed.
fn open(store: &MemoryStore, user: UserId) -> usize {
    let rows = store.challenges();
    rows.iter()
        .filter(|row| row.user_id == Some(user) && row.consumed_at.is_none())
        .count()
}

fn identity() -> IdentityId {
    IdentityId::new(Timestamp::from_unix_micros(0).unwrap(), [3; 10]).unwrap()
}

#[test]
fn ses_12_sto_12_each_challenge_of_a_provider_sign_in_keeps_the_identity() {
    let test = Test::with(true, true);
    let first = test.sign_in(true);
    assert_eq!(test.stored_identity(first.0), Some(identity()));
    let second = test.answer(&first, FactorKind::ProviderSignIn, None);
    let second = second.unwrap();
    assert_eq!(test.stored_identity(second.0), Some(identity()));
    let token = test.link().1;
    let third = test.answer(&second, FactorKind::DeviceConfirmation, Some(token));
    let third = third.unwrap();
    assert_eq!(test.stored_identity(third.0), Some(identity()));
    assert_eq!(test.answer(&third, FactorKind::Totp, None), None);
    // A sign-in that gives no identity keeps none.
    let attempt = Authenticated::new(test.user).method(AuthMethod::Provider, Strength::Classical);
    assert_eq!(test.stored_identity(test.start(attempt).0), None);
}

#[test]
fn ses_12_sto_12_the_second_factor_of_a_known_browser_keeps_the_identity() {
    let test = Test::with(true, true);
    // A complete sign-in gives the browser its device token.
    let first = test.sign_in(false);
    let token = test.link().1;
    let second = test.answer(&first, FactorKind::DeviceConfirmation, Some(token));
    let (id, binding) = second.unwrap();
    let cx = test.world.cx(caller_with_binding(&binding));
    let input = VerifyChallengeInput {
        method: FactorKind::Totp,
        token: None,
        trust_device: false,
    };
    let reply = verify_challenge(&cx, id, &input, RawInput { body: GOOD_CODE });
    let reply = now_or_never(reply).unwrap().unwrap();
    let device = reply
        .effects
        .client_state
        .iter()
        .find(|state| state.name == pqauth_core::device::DEVICE_COOKIE)
        .and_then(|state| state.value.clone())
        .unwrap();
    let known = |binding: Option<&str>| Caller {
        known_device: Some(Secret::new(device.clone())),
        challenge_binding: binding.map(|text| Secret::new(text.to_owned())),
        ..Caller::default()
    };
    for cross_site in [false, true] {
        let attempt = Authenticated::new(test.user)
            .method(AuthMethod::Provider, Strength::Classical)
            .identity(identity())
            .cross_site(cross_site);
        let cx = test.world.cx(known(None));
        let outcome = test.world.complete(&cx, attempt).unwrap();
        let reply = sign_in_reply(&cx, outcome).unwrap();
        let mut id = reply.body.challenge.unwrap().id;
        if cross_site {
            let binding = reply.effects.client_state[0].value.clone().unwrap();
            let cx = test.world.cx(known(Some(&binding)));
            let input = VerifyChallengeInput {
                method: FactorKind::ProviderSignIn,
                token: None,
                trust_device: false,
            };
            let reply = verify_challenge(&cx, id, &input, RawInput { body: b"{}" });
            id = now_or_never(reply)
                .unwrap()
                .unwrap()
                .body
                .challenge
                .unwrap()
                .id;
        }
        let store = &test.world.ports.store;
        let (_, row) = now_or_never(store.find_pending_sign_in(id))
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(row.factors, [FactorKind::Totp]);
        assert_eq!(row.identity, Some(identity()));
    }
}

#[test]
fn ses_12_arc_5_a_deny_of_a_provider_sign_in_unlinks_in_place_of_the_lock_and_the_reset() {
    let test = Test::new();
    test.world.sign_in(test.user);
    test.sign_in(false);
    let link = test.link();
    // SES-12: the deny ends the pending sign-in of the form provider before the unlink.
    test.sign_in(true);
    assert_eq!(test.deny(&link), Ok(()));
    assert_eq!(
        test.recorder.calls(),
        [Call::Unlink(test.user, identity(), 1, 0)]
    );
    assert_eq!(test.denied(), 1);
    assert_eq!((test.sessions(), test.devices()), (1, 1));
    // The confirmation link is the only message.
    assert_eq!(test.messages().len(), 1);
    assert_eq!(open(&test.world.ports.store, test.user), 0);
    // SES-11: the link expires last.
    assert_eq!(test.deny(&link), Err(ErrorCode::ChallengeExpired));
    assert_eq!(test.recorder.calls().len(), 1);
}

#[test]
fn ses_12_a_deny_after_a_complete_provider_sign_in_unlinks_before_it_revokes_the_sessions() {
    let test = Test::new();
    test.world.sign_in(test.user);
    let first = test.sign_in(false);
    let link = test.link();
    let token = Some(link.1.clone());
    assert_eq!(
        test.answer(&first, FactorKind::DeviceConfirmation, token),
        None
    );
    assert_eq!((test.sessions(), test.devices()), (2, 2));
    assert_eq!(test.deny(&link), Ok(()));
    assert_eq!(
        test.recorder.calls(),
        [Call::Unlink(test.user, identity(), 2, 0)]
    );
    assert_eq!((test.sessions(), test.devices()), (0, 0));
    assert_eq!(test.denied(), 1);
    assert_eq!(test.messages().len(), 1);
}

#[test]
fn ses_12_ses_11_a_deny_whose_unlink_fails_can_be_sent_again() {
    let test = Test::new();
    *test.recorder.fail.lock().unwrap() = 1;
    let first = test.sign_in(false);
    let link = test.link();
    let token = Some(link.1.clone());
    test.answer(&first, FactorKind::DeviceConfirmation, token);
    assert_eq!(test.deny(&link), Err(ErrorCode::Unavailable));
    assert_eq!((test.sessions(), test.denied()), (1, 0));
    assert_eq!(test.deny(&link), Ok(()));
    assert_eq!(test.recorder.calls().len(), 2);
    assert_eq!((test.sessions(), test.devices()), (0, 0));
    assert_eq!((test.denied(), test.messages().len()), (1, 1));
}

#[test]
fn ses_12_a_deny_with_no_identity_or_no_contract_does_the_other_steps() {
    for registered in [true, false] {
        let test = Test::with(registered, false);
        let mut attempt =
            Authenticated::new(test.user).method(AuthMethod::Provider, Strength::Classical);
        if !registered {
            attempt = attempt.identity(identity());
        }
        let first = test.start(attempt);
        let link = test.link();
        let token = Some(link.1.clone());
        test.answer(&first, FactorKind::DeviceConfirmation, token);
        assert_eq!(test.deny(&link), Ok(()));
        assert_eq!(test.recorder.calls(), []);
        assert_eq!((test.sessions(), test.devices()), (0, 0));
        assert_eq!((test.denied(), test.messages().len()), (1, 1));
        assert_eq!(test.deny(&link), Err(ErrorCode::ChallengeExpired));
    }
}

#[test]
fn ses_12_adp_20_a_deny_of_a_provider_sign_in_operates_with_no_mailer() {
    let test = Test::new();
    test.sign_in(false);
    let link = test.link();
    // A second instance on the same store has no mailer. It makes different identifiers.
    let ports = &test.world.ports;
    let auth = Auth::builder_unchecked()
        .base_url(fixtures::BASE_URL)
        .unwrap()
        .store(ports.store.clone())
        .keyring(fixtures::keyring())
        .runtime(ports.runtime())
        .entropy(FakeEntropy::with_seed(900))
        .key_value(MemoryKeyValue::new(Arc::new(ports.clock.clone())))
        .sessions(confirming())
        .feature(Provider {
            recorder: Arc::clone(&test.recorder),
            unlink: true,
        })
        .build()
        .unwrap();
    assert!(auth.mailer().is_none());
    assert_eq!(deny_on(&auth, &link), Ok(()));
    assert_eq!(test.recorder.calls().len(), 1);
}

#[test]
fn ses_11_ses_12_a_deny_of_a_password_sign_in_locks_and_resets_and_unlinks_nothing() {
    let test = Test::new();
    // Only the method selects the steps. An identity of a password sign-in has no effect.
    test.start(Authenticated::new(test.user).identity(identity()));
    let link = test.link();
    assert_eq!(test.deny(&link), Ok(()));
    assert_eq!(test.recorder.calls(), [Call::Lock(test.user)]);
    let messages = test.messages();
    assert_eq!(messages.len(), 2);
    assert!(matches!(messages[1], OutboundEmail::ForcedPasswordReset(_)));
}

#[test]
fn ses_11_tfa_7_a_deny_of_a_social_sign_in_keeps_the_second_factor_challenge_of_a_different_sign_in()
 {
    let test = Test::with(true, true);
    // A password sign-in of the user waits for its second factor.
    let first = test.start(Authenticated::new(test.user));
    let token = test.link().1;
    let second = test.answer(&first, FactorKind::DeviceConfirmation, Some(token));
    let second = second.unwrap();
    test.sign_in(false);
    let link = test.link();
    assert_eq!(test.deny(&link), Ok(()));
    assert_eq!(test.answer(&second, FactorKind::Totp, None), None);
    assert_eq!(test.sessions(), 1);
}
