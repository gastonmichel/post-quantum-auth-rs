//! The flows of the credentials feature: sign-up, sign-in, deny, verification, reset,
//! password change and email change (CRD-1, CRD-4, CRD-5, CRD-6, SES-10, SES-11).

use core::future::Future;
use core::net::{IpAddr, Ipv4Addr};
use core::pin::Pin;
use core::task::{Context, Poll};
use std::sync::Arc;

use pqauth_core::contracts::FactorKind;
use pqauth_core::device::DEVICE_COOKIE;
use pqauth_core::devices::{DenySignInInput, deny_sign_in};
use pqauth_core::feature::{FeatureId, RawInput};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::operation::{Effects, Operation as _, OperationId, SessionEffect};
use pqauth_core::ports::Clock as _;
use pqauth_core::sessions::require;
use pqauth_core::sign_in::{
    CHALLENGE_COOKIE, PASSKEY_COOKIE, VerifyChallengeInput, verify_challenge,
};
use pqauth_core::user::User;
use pqauth_core::{Auth, Caller, Cx, ErrorCode, Store};
use pqauth_credentials::change::{ChangePassword, SetPassword};
use pqauth_credentials::email_change::{ConfirmEmailChange, RequestEmailChange};
use pqauth_credentials::reset::{CheckReset, RequestReset, ResetPassword};
use pqauth_credentials::sign_in::SignIn;
use pqauth_credentials::sign_up::SignUp;
use pqauth_credentials::store::{CredentialStore, StoredPassword};
use pqauth_credentials::verify::VerifyEmailAddress;
use pqauth_credentials::{Credentials, CredentialsConfig};
use pqauth_crypto::password::{self, Argon2Params};
use pqauth_types::{ChallengeId, Email, Secret, Timestamp};

use crate::MemoryKeyValue;
use crate::builder::{TestPorts, fixtures};

/// The Argon2id parameters of the scenarios: the smallest that Argon2 accepts.
const SMALL: Argon2Params = Argon2Params {
    memory_kib: 8,
    iterations: 1,
    lanes: 1,
};

/// The password of the scenarios.
pub(crate) const GOOD: &str = "correct horse battery staple";

/// The world of one scenario: the fake ports, the store and the `Auth` value.
pub(crate) struct World<S> {
    pub(crate) ports: TestPorts,
    pub(crate) store: S,
    pub(crate) auth: Auth,
}

/// The cookies of one browser.
#[derive(Debug, Default, Clone)]
pub(crate) struct Browser {
    pub(crate) session: Option<String>,
    pub(crate) challenge: Option<String>,
    pub(crate) device: Option<String>,
    /// The cookie `__Host-pqauth.passkey` of a passkey sign-in (PKY-10).
    pub(crate) passkey: Option<String>,
}

impl Browser {
    pub(crate) fn caller(&self) -> Caller {
        Caller {
            credential: self.session.clone().map(Secret::new),
            challenge_binding: self.challenge.clone().map(Secret::new),
            known_device: self.device.clone().map(Secret::new),
            passkey_challenge: self.passkey.clone().map(Secret::new),
            client_address: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
            ..Caller::default()
        }
    }

    pub(crate) fn apply(&mut self, effects: Effects) {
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
            } else if state.name == DEVICE_COOKIE {
                self.device = state.value;
            } else if state.name == PASSKEY_COOKIE {
                self.passkey = state.value;
            }
        }
    }
}

impl<S: Store + CredentialStore + Clone> World<S> {
    pub(crate) fn new(store: S) -> Self {
        let ports = TestPorts::new();
        let mut config = CredentialsConfig::default();
        config.argon2 = SMALL;
        let auth = Auth::builder()
            .base_url(fixtures::BASE_URL)
            .unwrap()
            .store(store.clone())
            .keyring(fixtures::keyring())
            .runtime(ports.runtime())
            .entropy(ports.entropy())
            .mailer(ports.outbox.clone())
            .no_breach_check()
            .key_value(MemoryKeyValue::new(Arc::new(ports.clock.clone())))
            .feature(Credentials::new(config, store.clone()))
            .build()
            .unwrap();
        Self { ports, store, auth }
    }

    /// Calls the operation `op` of the feature from `browser`, after the requirement of
    /// its route. Gives the body of the reply, or the code of the error.
    pub(crate) async fn call(
        &self,
        browser: &mut Browser,
        op: OperationId,
        body: &str,
    ) -> Result<String, ErrorCode> {
        let cx = Cx::resolve(&self.auth, browser.caller()).await.unwrap();
        let route = self
            .auth
            .routes()
            .find(|route| route.operation == op)
            .unwrap();
        require(&cx, route.requires).map_err(|error| error.code())?;
        let feature = self
            .auth
            .features()
            .find(|feature| feature.id() == FeatureId::Credentials)
            .unwrap();
        let input = RawInput {
            body: body.as_bytes(),
        };
        match feature.call(&cx, op, input).await {
            Ok(reply) => {
                browser.apply(reply.effects);
                Ok(String::from_utf8(reply.body).unwrap())
            }
            Err(error) => Err(error.code()),
        }
    }

    /// Runs the spawned tasks, and gives the messages of the outbox.
    ///
    /// A task of a real store waits for its database. Thus the function polls the tasks
    /// again after a yield, until no task waits. A task can also spawn a task, for example
    /// the mail of a reset request (CRD-5).
    pub(crate) async fn messages(&self) -> Vec<OutboundEmail> {
        loop {
            self.ports.spawner.run_until_idle();
            if self.ports.spawner.pending() == 0 {
                break;
            }
            YieldNow(false).await;
        }
        self.ports.outbox.messages()
    }

    /// Gives the time of the fake clock.
    pub(crate) fn now(&self) -> Timestamp {
        let micros = i64::try_from(self.ports.clock.now().as_micros()).unwrap();
        Timestamp::from_unix_micros(micros).unwrap()
    }

    /// Writes the user `n` with the password [`GOOD`], and gives the user.
    pub(crate) async fn password_user(&self, n: u8, verified: bool) -> User {
        let user = User {
            id: fixtures::user_id(n),
            email: Some(Email::new(format!("user{n}@example.com"))),
            email_verified_at: verified.then(|| self.now()),
            name: Some(format!("User {n}")),
        };
        let hash = password::hash(
            &SMALL,
            &Secret::new(GOOD.to_owned()),
            None,
            &self.ports.entropy(),
        )
        .unwrap();
        let row = StoredPassword {
            hash,
            pepper_version: None,
            reset_required_at: None,
            updated_at: self.now(),
        };
        self.store
            .create_user_with_password(&user, &row, self.now())
            .await
            .unwrap();
        user
    }

    /// Signs in `browser` with the address of the user `n` and `password`.
    pub(crate) async fn sign_in(
        &self,
        browser: &mut Browser,
        n: u8,
        password: &str,
    ) -> Result<String, ErrorCode> {
        let body = format!(r#"{{"email":"user{n}@example.com","password":"{password}"}}"#);
        self.call(browser, SignIn::ID, &body).await
    }
}

/// A future that is pending one time. Thus the runtime of the test can drive the I/O of
/// the database.
pub(crate) struct YieldNow(pub(crate) bool);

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

/// Gives the value of the query parameter `name` of `link`.
pub(crate) fn query(link: &str, name: &str) -> String {
    let query = link.split_once('?').unwrap().1;
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix(&format!("{name}=")))
        .unwrap()
        .to_owned()
}

/// Gives the link of the last message of `messages`, if it is of the type `kind`.
pub(crate) fn last_link(messages: &[OutboundEmail], kind: &str) -> String {
    let last = messages.last().unwrap();
    assert_eq!(last.type_name(), kind);
    match last {
        OutboundEmail::VerifyEmail(message) => message.link.clone(),
        OutboundEmail::DeviceConfirmation(message) => message.link.clone(),
        OutboundEmail::PasswordReset(message) => message.link.clone(),
        OutboundEmail::ForcedPasswordReset(message) => message.link.clone(),
        OutboundEmail::EmailChangeVerify(message) => message.link.clone(),
        OutboundEmail::EmailChangeApprove(message) => message.link.clone(),
        other => panic!("the message {} has no link", other.type_name()),
    }
}

/// CRD-1, CRD-4, SES-10: sign-up, verification in the same browser, and a later password
/// sign-in in that known browser. A different browser must confirm the device.
pub async fn crd_4_scenario_sign_up_verify_and_sign_in<S: Store + CredentialStore + Clone>(
    store: S,
) {
    let world = World::new(store);
    let mut browser = Browser::default();
    let body = r#"{"email":"ada@example.com","name":"Ada"}"#;
    let reply = world.call(&mut browser, SignUp::ID, body).await.unwrap();
    assert_eq!(reply, r#"{"status":"verification_required"}"#);
    let link = last_link(&world.messages().await, "VerifyEmail");
    let token = query(&link, "token");
    let body = format!(r#"{{"token":"{token}","password":"{GOOD}"}}"#);
    let reply = world
        .call(&mut browser, VerifyEmailAddress::ID, &body)
        .await
        .unwrap();
    assert!(reply.contains(r#""status":"complete""#), "{reply}");
    assert!(browser.session.is_some());
    assert!(browser.device.is_some());
    browser.session = None;
    let body = format!(r#"{{"email":"ada@example.com","password":"{GOOD}"}}"#);
    let reply = world.call(&mut browser, SignIn::ID, &body).await.unwrap();
    assert!(reply.contains(r#""status":"complete""#), "{reply}");
    let mut other = Browser::default();
    let reply = world.call(&mut other, SignIn::ID, &body).await.unwrap();
    assert!(
        reply.contains(r#""status":"challenge_required""#),
        "{reply}"
    );
    let link = last_link(&world.messages().await, "DeviceConfirmation");
    let id: ChallengeId = query(&link, "challenge").parse().unwrap();
    let input = VerifyChallengeInput {
        method: FactorKind::DeviceConfirmation,
        token: Some(query(&link, "token")),
        trust_device: false,
    };
    let answer = format!(
        r#"{{"method":"device_confirmation","token":"{}"}}"#,
        query(&link, "token")
    );
    let cx = Cx::resolve(&world.auth, other.caller()).await.unwrap();
    let reply = verify_challenge(
        &cx,
        id,
        &input,
        RawInput {
            body: answer.as_bytes(),
        },
    )
    .await
    .unwrap();
    other.apply(reply.effects);
    assert!(other.session.is_some());
    let wrong = r#"{"email":"ada@example.com","password":"a wrong password, but long"}"#;
    assert_eq!(
        world.call(&mut other, SignIn::ID, wrong).await,
        Err(ErrorCode::InvalidCredentials)
    );
}

/// SES-11, ARC-5: the "this was not me" link marks the password, and the correct password
/// then gets `invalid_credentials`, also in a known browser.
pub async fn ses_11_scenario_a_deny_locks_the_password<S: Store + CredentialStore + Clone>(
    store: S,
) {
    let world = World::new(store);
    let user = world.password_user(1, true).await;
    let mut attacker = Browser::default();
    let reply = world.sign_in(&mut attacker, 1, GOOD).await.unwrap();
    assert!(
        reply.contains(r#""status":"challenge_required""#),
        "{reply}"
    );
    let link = last_link(&world.messages().await, "DeviceConfirmation");
    let id: ChallengeId = query(&link, "challenge").parse().unwrap();
    let cx = Cx::resolve(&world.auth, Browser::default().caller())
        .await
        .unwrap();
    let input = DenySignInInput {
        token: query(&link, "token"),
    };
    deny_sign_in(&cx, id, &input).await.unwrap();
    let stored = world.store.find_password(user.id).await.unwrap().unwrap();
    assert!(stored.reset_required_at.is_some());
    assert_eq!(
        world.sign_in(&mut attacker, 1, GOOD).await,
        Err(ErrorCode::InvalidCredentials)
    );
    last_link(&world.messages().await, "ForcedPasswordReset");
}

/// SES-11, CRD-4: a correct password for an address that is not verified sends a new link.
/// The link verifies the address, and the browser becomes known.
pub async fn ses_11_scenario_an_unverified_address_gets_a_new_link<
    S: Store + CredentialStore + Clone,
>(
    store: S,
) {
    let world = World::new(store);
    let user = world.password_user(1, false).await;
    let mut browser = Browser::default();
    assert_eq!(
        world.sign_in(&mut browser, 1, GOOD).await,
        Err(ErrorCode::EmailNotVerified)
    );
    let link = last_link(&world.messages().await, "VerifyEmail");
    let body = format!(r#"{{"token":"{}"}}"#, query(&link, "token"));
    let reply = world
        .call(&mut browser, VerifyEmailAddress::ID, &body)
        .await
        .unwrap();
    assert_eq!(reply, r#"{"status":"verified"}"#);
    assert!(browser.device.is_some());
    let found = world.store.find_user(user.id).await.unwrap().unwrap();
    assert!(found.email_verified_at.is_some());
    let reply = world.sign_in(&mut browser, 1, GOOD).await.unwrap();
    assert!(reply.contains(r#""status":"complete""#), "{reply}");
}

/// CRD-5, SES-6, SES-11: a reset request sends a link after the response. The reset sets
/// the new password, revokes each session and each known device, and the browser of the
/// reset becomes the only known device.
pub async fn crd_5_scenario_a_reset_revokes_the_sessions_and_the_devices<
    S: Store + CredentialStore + Clone,
>(
    store: S,
) {
    let world = World::new(store);
    let user = world.password_user(1, true).await;
    let mut old = Browser::default();
    world.sign_in(&mut old, 1, GOOD).await.unwrap();
    let link = last_link(&world.messages().await, "DeviceConfirmation");
    let id: ChallengeId = query(&link, "challenge").parse().unwrap();
    let input = VerifyChallengeInput {
        method: FactorKind::DeviceConfirmation,
        token: Some(query(&link, "token")),
        trust_device: false,
    };
    let cx = Cx::resolve(&world.auth, old.caller()).await.unwrap();
    let reply = verify_challenge(&cx, id, &input, RawInput { body: b"{}" })
        .await
        .unwrap();
    old.apply(reply.effects);
    assert!(old.session.is_some());
    let mut browser = Browser::default();
    let body = r#"{"email":"user1@example.com"}"#;
    let reply = world
        .call(&mut browser, RequestReset::ID, body)
        .await
        .unwrap();
    assert_eq!(reply, "{}");
    let link = last_link(&world.messages().await, "PasswordReset");
    let token = query(&link, "token");
    let check = format!(r#"{{"token":"{token}"}}"#);
    let reply = world
        .call(&mut browser, CheckReset::ID, &check)
        .await
        .unwrap();
    assert!(reply.contains(r#""status":"valid""#), "{reply}");
    let new = "a new and long enough password";
    let body = format!(r#"{{"token":"{token}","password":"{new}"}}"#);
    world
        .call(&mut browser, ResetPassword::ID, &body)
        .await
        .unwrap();
    assert!(browser.session.is_none());
    assert!(browser.device.is_some());
    let now = world.now();
    assert_eq!(
        world.store.list_sessions(user.id, now).await.unwrap().len(),
        0
    );
    assert_eq!(
        world.store.list_devices(user.id, now).await.unwrap().len(),
        1
    );
    assert_eq!(
        world.call(&mut browser, ResetPassword::ID, &body).await,
        Err(ErrorCode::ChallengeConsumed)
    );
    assert_eq!(
        world.sign_in(&mut browser, 1, GOOD).await,
        Err(ErrorCode::InvalidCredentials)
    );
    let reply = world.sign_in(&mut browser, 1, new).await.unwrap();
    assert!(reply.contains(r#""status":"complete""#), "{reply}");
    let reply = world.sign_in(&mut old, 1, new).await.unwrap();
    assert!(
        reply.contains(r#""status":"challenge_required""#),
        "{reply}"
    );
}

/// Signs `browser` in as the user `n`, and confirms the device with the link of the outbox.
async fn confirmed_sign_in<S: Store + CredentialStore + Clone>(
    world: &World<S>,
    browser: &mut Browser,
    n: u8,
) {
    world.sign_in(browser, n, GOOD).await.unwrap();
    let link = last_link(&world.messages().await, "DeviceConfirmation");
    let id: ChallengeId = query(&link, "challenge").parse().unwrap();
    let input = VerifyChallengeInput {
        method: FactorKind::DeviceConfirmation,
        token: Some(query(&link, "token")),
        trust_device: false,
    };
    let cx = Cx::resolve(&world.auth, browser.caller()).await.unwrap();
    let reply = verify_challenge(&cx, id, &input, RawInput { body: b"{}" })
        .await
        .unwrap();
    browser.apply(reply.effects);
    assert!(browser.session.is_some());
}

/// CRD-6, SES-3, SES-6: a password change revokes the other sessions, rotates the token of
/// the request, and keeps the known devices. A user with a password cannot set a first one.
pub async fn crd_6_scenario_a_change_revokes_the_other_sessions<
    S: Store + CredentialStore + Clone,
>(
    store: S,
) {
    let world = World::new(store);
    let user = world.password_user(1, true).await;
    let mut browser = Browser::default();
    confirmed_sign_in(&world, &mut browser, 1).await;
    let mut other = Browser::default();
    confirmed_sign_in(&world, &mut other, 1).await;
    let before = browser.session.clone();
    let new = "a new and long enough password";
    let body = format!(r#"{{"current_password":"{GOOD}","new_password":"{new}"}}"#);
    world
        .call(&mut browser, ChangePassword::ID, &body)
        .await
        .unwrap();
    assert!(browser.session.is_some());
    assert_ne!(browser.session, before);
    let now = world.now();
    assert_eq!(
        world.store.list_sessions(user.id, now).await.unwrap().len(),
        1
    );
    assert_eq!(
        world.store.list_devices(user.id, now).await.unwrap().len(),
        2
    );
    assert_eq!(
        world.call(&mut other, ChangePassword::ID, &body).await,
        Err(ErrorCode::Unauthenticated)
    );
    let set = format!(r#"{{"password":"{new}"}}"#);
    assert_eq!(
        world.call(&mut browser, SetPassword::ID, &set).await,
        Err(ErrorCode::AlreadyExists)
    );
    let mut third = Browser::default();
    assert_eq!(
        world.sign_in(&mut third, 1, GOOD).await,
        Err(ErrorCode::InvalidCredentials)
    );
    let mut known = other;
    let reply = world.sign_in(&mut known, 1, new).await.unwrap();
    assert!(reply.contains(r#""status":"complete""#), "{reply}");
}

/// Gives the link of the last message of the type `kind` in `messages`.
fn link_of(messages: &[OutboundEmail], kind: &str) -> String {
    let index = messages
        .iter()
        .rposition(|message| message.type_name() == kind)
        .unwrap();
    last_link(&messages[..=index], kind)
}

/// CRD-6, API-6, SES-6: an email change sends a link to the new address and a link to the
/// old address. The address changes only after the two links, from any browser. Then the
/// other sessions are revoked, and each address gets a notice.
pub async fn crd_6_scenario_an_email_change_needs_both_links<S: Store + CredentialStore + Clone>(
    store: S,
) {
    let world = World::new(store);
    let user = world.password_user(1, true).await;
    let mut browser = Browser::default();
    confirmed_sign_in(&world, &mut browser, 1).await;
    let mut other = Browser::default();
    confirmed_sign_in(&world, &mut other, 1).await;
    let body = r#"{"email":"ada.new@example.com"}"#;
    let reply = world
        .call(&mut browser, RequestEmailChange::ID, body)
        .await
        .unwrap();
    assert_eq!(reply, "{}");
    let messages = world.messages().await;
    let verify = link_of(&messages, "EmailChangeVerify");
    let approve = link_of(&messages, "EmailChangeApprove");
    let mut anywhere = Browser::default();
    let answer = |link: &str| format!(r#"{{"token":"{}"}}"#, query(link, "token"));
    let reply = world
        .call(&mut anywhere, ConfirmEmailChange::ID, &answer(&verify))
        .await
        .unwrap();
    assert_eq!(reply, r#"{"status":"pending"}"#);
    let found = world.store.find_user(user.id).await.unwrap().unwrap();
    assert_eq!(found.email, user.email);
    let reply = world
        .call(&mut anywhere, ConfirmEmailChange::ID, &answer(&approve))
        .await
        .unwrap();
    assert_eq!(reply, r#"{"status":"changed"}"#);
    let found = world.store.find_user(user.id).await.unwrap().unwrap();
    assert_eq!(found.email, Some(Email::new("ada.new@example.com")));
    let now = world.now();
    assert_eq!(
        world.store.list_sessions(user.id, now).await.unwrap().len(),
        1
    );
    assert_eq!(
        world.store.list_devices(user.id, now).await.unwrap().len(),
        2
    );
    let notices = world
        .messages()
        .await
        .iter()
        .filter(|message| message.type_name() == "EmailChanged")
        .count();
    assert_eq!(notices, 2);
    assert_eq!(
        world
            .call(&mut anywhere, ConfirmEmailChange::ID, &answer(&verify))
            .await,
        Err(ErrorCode::InvalidToken)
    );
    let body = format!(r#"{{"email":"ada.new@example.com","password":"{GOOD}"}}"#);
    let reply = world.call(&mut other, SignIn::ID, &body).await.unwrap();
    assert!(reply.contains(r#""status":"complete""#), "{reply}");
}

/// CRD-6, CRD-10: the application sets a new address. The call ends the open email change,
/// revokes each session and each known device, and sends a notice to each address.
pub async fn crd_6_scenario_set_email_revokes_the_sessions_and_the_devices<
    S: Store + CredentialStore + Clone,
>(
    store: S,
) {
    let world = World::new(store);
    let user = world.password_user(1, true).await;
    let mut browser = Browser::default();
    confirmed_sign_in(&world, &mut browser, 1).await;
    let body = r#"{"email":"ada.new@example.com"}"#;
    world
        .call(&mut browser, RequestEmailChange::ID, body)
        .await
        .unwrap();
    let verify = link_of(&world.messages().await, "EmailChangeVerify");
    world
        .auth
        .users()
        .set_email(user.id, Email::new("ada.lost@example.com"))
        .await
        .unwrap();
    let found = world.store.find_user(user.id).await.unwrap().unwrap();
    assert_eq!(found.email, Some(Email::new("ada.lost@example.com")));
    let now = world.now();
    assert_eq!(
        world.store.list_sessions(user.id, now).await.unwrap().len(),
        0
    );
    assert_eq!(
        world.store.list_devices(user.id, now).await.unwrap().len(),
        0
    );
    let notices = world
        .messages()
        .await
        .iter()
        .filter(|message| message.type_name() == "EmailChanged")
        .count();
    assert_eq!(notices, 2);
    let answer = format!(r#"{{"token":"{}"}}"#, query(&verify, "token"));
    assert_eq!(
        world
            .call(&mut Browser::default(), ConfirmEmailChange::ID, &answer)
            .await,
        Err(ErrorCode::ChallengeExpired)
    );
    let body = format!(r#"{{"email":"ada.lost@example.com","password":"{GOOD}"}}"#);
    let reply = world
        .call(&mut Browser::default(), SignIn::ID, &body)
        .await
        .unwrap();
    assert!(
        reply.contains(r#""status":"challenge_required""#),
        "{reply}"
    );
}
