//! The flows of the passwordless feature: the email link and the email code (PWL-1,
//! PWL-2, PWL-3).

use core::future::Future;
use core::net::{IpAddr, Ipv4Addr};
use core::pin::Pin;
use core::task::{Context, Poll};
use core::time::Duration;
use std::sync::Arc;

use pqauth_core::feature::{FeatureId, RawInput};
use pqauth_core::mail::{OutboundEmail, SignInLink};
use pqauth_core::operation::{Effects, Operation as _, OperationId, SessionEffect};
use pqauth_core::ports::Clock as _;
use pqauth_core::route::Requirement;
use pqauth_core::sessions::require;
use pqauth_core::sign_in::CHALLENGE_COOKIE;
use pqauth_core::user::User;
use pqauth_core::{Auth, Caller, Cx, ErrorCode, Store};
use pqauth_passwordless::email::{CompleteEmailSignIn, RequestEmailSignIn};
use pqauth_passwordless::handoff::{ExchangeHandoff, StartHandoff};
use pqauth_passwordless::step_up::{CompleteEmailStepUp, RequestEmailStepUp};
use pqauth_passwordless::store::PasswordlessStore;
use pqauth_passwordless::{Passwordless, PasswordlessConfig};
use pqauth_types::{Email, Secret, Timestamp};

use crate::MemoryKeyValue;
use crate::builder::{TestPorts, fixtures};

/// The world of one scenario: the fake ports, the store and the `Auth` value.
struct World<S> {
    ports: TestPorts,
    store: S,
    auth: Auth,
}

/// The cookies of one browser.
#[derive(Debug, Default, Clone)]
struct Browser {
    session: Option<String>,
    challenge: Option<String>,
}

impl Browser {
    fn caller(&self) -> Caller {
        Caller {
            credential: self.session.clone().map(Secret::new),
            challenge_binding: self.challenge.clone().map(Secret::new),
            client_address: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
            ..Caller::default()
        }
    }

    fn apply(&mut self, effects: Effects) {
        match effects.session {
            SessionEffect::Issue(issued) => {
                self.session = Some(issued.token.expose_secret().to_owned());
            }
            SessionEffect::Clear => self.session = None,
            SessionEffect::Keep => {}
        }
        for state in effects.client_state {
            if state.name == CHALLENGE_COOKIE {
                self.challenge = state.value;
            }
        }
    }
}

impl<S: Store + PasswordlessStore + Clone> World<S> {
    fn new(store: S, config: PasswordlessConfig) -> Self {
        let ports = TestPorts::new();
        let auth = Auth::builder_unchecked()
            .base_url(fixtures::BASE_URL)
            .unwrap()
            .store(store.clone())
            .keyring(fixtures::keyring())
            .runtime(ports.runtime())
            .entropy(ports.entropy())
            .mailer(ports.outbox.clone())
            .key_value(MemoryKeyValue::new(Arc::new(ports.clock.clone())))
            .feature(Passwordless::new(config, store.clone()))
            .build()
            .unwrap();
        Self { ports, store, auth }
    }

    /// Calls the operation `op` of the feature from `browser`. Gives the body of the
    /// reply, or the code of the error.
    async fn call(
        &self,
        browser: &mut Browser,
        op: OperationId,
        body: &str,
    ) -> Result<serde_json::Value, ErrorCode> {
        let cx = Cx::resolve(&self.auth, browser.caller()).await.unwrap();
        let feature = self
            .auth
            .features()
            .find(|feature| feature.id() == FeatureId::Passwordless)
            .unwrap();
        let input = RawInput {
            body: body.as_bytes(),
        };
        match feature.call(&cx, op, input).await {
            Ok(reply) => {
                browser.apply(reply.effects);
                Ok(serde_json::from_slice(&reply.body).unwrap())
            }
            Err(error) => Err(error.code()),
        }
    }

    /// Asks for a sign-in for `email` from `browser`, and gives the challenge identifier.
    async fn ask(&self, browser: &mut Browser, body: serde_json::Value) -> String {
        let reply = self
            .call(browser, RequestEmailSignIn::ID, &body.to_string())
            .await
            .unwrap();
        assert_eq!(reply["status"], "sent");
        reply["challenge_id"].as_str().unwrap().to_owned()
    }

    async fn open_link(
        &self,
        browser: &mut Browser,
        token: &str,
    ) -> Result<serde_json::Value, ErrorCode> {
        let body = serde_json::json!({ "token": token }).to_string();
        self.call(browser, CompleteEmailSignIn::ID, &body).await
    }

    async fn type_code(
        &self,
        browser: &mut Browser,
        challenge: &str,
        code: &str,
    ) -> Result<serde_json::Value, ErrorCode> {
        let body = serde_json::json!({ "challenge_id": challenge, "code": code }).to_string();
        self.call(browser, CompleteEmailSignIn::ID, &body).await
    }

    /// Runs the spawned tasks, and gives the last `SignInLink` message.
    ///
    /// A task of a real store waits for its database. Thus the function polls the tasks
    /// again after a yield, until no task waits.
    async fn last_link(&self) -> SignInLink {
        loop {
            self.ports.spawner.run_until_idle();
            if self.ports.spawner.pending() == 0 {
                break;
            }
            YieldNow(false).await;
        }
        let messages = self.ports.outbox.messages();
        let Some(OutboundEmail::SignInLink(message)) = messages.last() else {
            panic!("the outbox has no SignInLink message: {messages:?}");
        };
        message.clone()
    }

    /// Asks for a step-up link from `browser`, and gives the input of its completion (SES-5).
    async fn ask_step_up(&self, browser: &mut Browser) -> String {
        let sent = self.call(browser, RequestEmailStepUp::ID, "{}").await;
        assert_eq!(sent.unwrap()["status"], "sent");
        while self.ports.spawner.pending() > 0 {
            self.ports.spawner.run_until_idle();
            YieldNow(false).await;
        }
        let messages = self.ports.outbox.messages();
        let Some(OutboundEmail::ReauthenticationLink(message)) = messages.last() else {
            panic!("the outbox has no ReauthenticationLink message: {messages:?}");
        };
        let token = message.link.split_once("?token=").unwrap().1;
        serde_json::json!({ "token": token }).to_string()
    }

    /// Gives `true` if the session of `browser` is fresh (SES-5).
    async fn is_fresh(&self, browser: &Browser) -> bool {
        let cx = Cx::resolve(&self.auth, browser.caller()).await.unwrap();
        require(&cx, Requirement::FreshSession).is_ok()
    }

    /// Gives the time of the fake clock.
    fn now(&self) -> Timestamp {
        let micros = i64::try_from(self.ports.clock.now().as_micros()).unwrap();
        Timestamp::from_unix_micros(micros).unwrap()
    }

    /// Writes the user `n` with an address that is not verified, and gives the user.
    async fn unverified_user(&self, n: u8) -> User {
        let user = User {
            id: fixtures::user_id(n),
            email: Some(Email::new(format!("user{n}@example.com"))),
            email_verified_at: None,
            name: Some(format!("User {n}")),
        };
        self.store.create_user(&user, self.now()).await.unwrap();
        user
    }
}

/// A future that is pending one time. Thus the runtime of the test can drive the I/O of
/// the database.
struct YieldNow(bool);

impl Future for YieldNow {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            return Poll::Ready(());
        }
        self.0 = true;
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

/// Gives the token of the link of `message`.
fn token(message: &SignInLink) -> String {
    let query = message.link.split_once('?').unwrap().1;
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix("token="))
        .unwrap()
        .to_owned()
}

/// PWL-1, PWL-2, PWL-3: a known user asks for a link and opens it in the same browser.
/// The link signs the user in, marks the address as verified, and works only one time.
pub async fn pwl_1_scenario_the_link_signs_in_a_known_user<S>(store: S)
where
    S: Store + PasswordlessStore + Clone,
{
    let world = World::new(store, PasswordlessConfig::default());
    let user = world.unverified_user(1).await;
    let mut browser = Browser::default();
    world
        .ask(
            &mut browser,
            serde_json::json!({ "email": "User1@example.com" }),
        )
        .await;
    let message = world.last_link().await;
    assert_eq!(message.code, "");
    let token = token(&message);
    let binding = browser.challenge.clone();
    let at = world.now();
    let reply = world.open_link(&mut browser, &token).await.unwrap();
    assert_eq!(reply["status"], "complete");
    assert_eq!(reply["user"]["id"], user.id.to_string());
    assert_eq!(
        reply["session"]["methods"],
        serde_json::json!(["email_link"])
    );
    assert!(browser.session.is_some());
    let stored = world.store.find_user(user.id).await.unwrap().unwrap();
    assert_eq!(stored.email_verified_at, Some(at));
    browser.challenge = binding;
    let again = world.open_link(&mut browser, &token).await;
    assert_eq!(again.err(), Some(ErrorCode::ChallengeConsumed));
}

/// PWL-1, PWL-2: a second request makes the first link invalid, and the second link
/// works only in the browser that asked for it.
pub async fn pwl_1_scenario_a_new_request_closes_the_earlier_link<S>(store: S)
where
    S: Store + PasswordlessStore + Clone,
{
    let world = World::new(store, PasswordlessConfig::default());
    world.unverified_user(1).await;
    let mut browser = Browser::default();
    let email = serde_json::json!({ "email": "user1@example.com" });
    world.ask(&mut browser, email.clone()).await;
    let first = token(&world.last_link().await);
    world.ports.clock.advance(Duration::from_secs(61));
    world.ask(&mut browser, email).await;
    let second = token(&world.last_link().await);
    let reply = world.open_link(&mut browser, &first).await;
    assert_eq!(reply.err(), Some(ErrorCode::ChallengeExpired));
    let mut other = Browser::default();
    let reply = world.open_link(&mut other, &second).await;
    assert_eq!(reply.err(), Some(ErrorCode::WrongBrowser));
    let reply = world.open_link(&mut browser, &second).await.unwrap();
    assert_eq!(reply["status"], "complete");
}

/// PWL-1, PWL-3: with `allow_sign_up` and the code, an unknown address signs up. A wrong
/// code counts one attempt, and the correct code creates a verified user.
pub async fn pwl_3_scenario_the_code_signs_up_a_new_user<S>(store: S)
where
    S: Store + PasswordlessStore + Clone,
{
    let mut config = PasswordlessConfig::default();
    config.allow_sign_up = true;
    config.same_device = false;
    let world = World::new(store, config);
    let mut browser = Browser::default();
    let body = serde_json::json!({ "email": "ada@example.com", "name": "Ada" });
    let challenge = world.ask(&mut browser, body).await;
    let code = world.last_link().await.code;
    assert_eq!(code.len(), 6);
    let digit = (code.as_bytes()[0] - b'0' + 1) % 10;
    let wrong = format!("{digit}{}", &code[1..]);
    let reply = world.type_code(&mut browser, &challenge, &wrong).await;
    assert_eq!(reply.err(), Some(ErrorCode::InvalidCredentials));
    let reply = world
        .type_code(&mut browser, &challenge, &code)
        .await
        .unwrap();
    assert_eq!(reply["status"], "complete");
    assert_eq!(
        reply["session"]["methods"],
        serde_json::json!(["email_code"])
    );
    let email = Email::new("ada@example.com");
    let user = PasswordlessStore::find_user_by_email(&world.store, &email)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply["user"]["id"], user.id.to_string());
    assert_eq!(user.name.as_deref(), Some("Ada"));
    assert!(user.email_verified_at.is_some());
}

/// PWL-7: a browser signs in with a link and asks for a code. A second client exchanges the
/// code for a session of its own. The code works one time, and only with a valid source
/// session.
pub async fn pwl_7_scenario_a_handoff_gives_a_session_to_a_second_client<S>(store: S)
where
    S: Store + PasswordlessStore + Clone,
{
    // The verifier and the challenge of RFC 7636, appendix B.
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    let world = World::new(store, PasswordlessConfig::default());
    let user = world.unverified_user(1).await;
    let mut browser = Browser::default();
    let email = serde_json::json!({ "email": "user1@example.com" });
    world.ask(&mut browser, email).await;
    let token = token(&world.last_link().await);
    world.open_link(&mut browser, &token).await.unwrap();

    let start = serde_json::json!({ "code_challenge": CHALLENGE }).to_string();
    let exchange = |reply: &serde_json::Value| {
        serde_json::json!({ "code": reply["code"], "code_verifier": VERIFIER }).to_string()
    };
    let reply = world.call(&mut browser, StartHandoff::ID, &start).await;
    let body = exchange(&reply.unwrap());
    let mut client = Browser::default();
    let reply = world.call(&mut client, ExchangeHandoff::ID, &body).await;
    let reply = reply.unwrap();
    assert_eq!(reply["status"], "complete");
    assert_eq!(
        reply["session"]["methods"],
        serde_json::json!(["email_link", "handoff"])
    );
    let cx = Cx::resolve(&world.auth, client.caller()).await.unwrap();
    assert_eq!(cx.session().unwrap().user.id, user.id);
    let again = world.call(&mut client, ExchangeHandoff::ID, &body).await;
    assert_eq!(again.err(), Some(ErrorCode::InvalidToken));

    let reply = world.call(&mut browser, StartHandoff::ID, &start).await;
    let body = exchange(&reply.unwrap());
    let revoked = world.store.delete_sessions(user.id, None).await.unwrap();
    assert_eq!(revoked.len(), 2);
    let late = world.call(&mut client, ExchangeHandoff::ID, &body).await;
    assert_eq!(late.err(), Some(ErrorCode::InvalidToken));
    let sessions = world.store.list_sessions(user.id, world.now()).await;
    assert_eq!(sessions, Ok(Vec::new()));
}

/// SES-5: a user with only an email link proves presence again. The link works one time, and
/// only in the session that asked for it. A deny ends an open link.
pub async fn ses_5_scenario_an_email_link_makes_a_session_fresh<S>(store: S)
where
    S: Store + PasswordlessStore + Clone,
{
    let world = World::new(store, PasswordlessConfig::default());
    let user = world.unverified_user(1).await;
    let (mut browser, mut other) = (Browser::default(), Browser::default());
    for client in [&mut browser, &mut other] {
        let email = serde_json::json!({ "email": "user1@example.com" });
        world.ask(client, email).await;
        let token = token(&world.last_link().await);
        world.open_link(client, &token).await.unwrap();
    }
    world.ports.clock.advance(Duration::from_mins(20));
    assert!(!world.is_fresh(&browser).await);

    let body = world.ask_step_up(&mut browser).await;
    let wrong = world.call(&mut other, CompleteEmailStepUp::ID, &body).await;
    assert_eq!(wrong.err(), Some(ErrorCode::WrongBrowser));
    let old = browser.clone();
    let reply = world.call(&mut browser, CompleteEmailStepUp::ID, &body);
    let reply = reply.await.unwrap();
    assert_eq!(reply["user"]["id"], user.id.to_string());
    assert!(world.is_fresh(&browser).await);
    assert!(!world.is_fresh(&other).await);
    let cx = Cx::resolve(&world.auth, old.caller()).await.unwrap();
    assert!(cx.session().is_none());
    let again = world.call(&mut browser, CompleteEmailStepUp::ID, &body);
    assert_eq!(again.await.err(), Some(ErrorCode::ChallengeConsumed));

    // ARC-7: one recipient gets at most 3 messages in one hour.
    world.ports.clock.advance(Duration::from_hours(1));
    let body = world.ask_step_up(&mut other).await;
    let denied = world.store.deny_sign_ins(user.id, world.now()).await;
    assert_eq!(denied, Ok(()));
    let late = world.call(&mut other, CompleteEmailStepUp::ID, &body).await;
    assert_eq!(late.err(), Some(ErrorCode::ChallengeConsumed));
    assert!(!world.is_fresh(&other).await);
}
