//! The test world of the credentials feature: an `Auth` value with the fake ports, the
//! feature, the HTTP service, and a browser.
#![allow(dead_code, unreachable_pub)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use http::header::{CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE};
use http::{Method, Request, Response};
use pqauth_codec::cookie::SetCookie;
use pqauth_codec::origin::TrustedOrigins;
use pqauth_core::Auth;
use pqauth_core::challenge::{Challenge, ChallengePurpose};
use pqauth_core::device::{DEVICE_COOKIE, DeviceStore as _, KnownDevice};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::ports::BoxFuture;
use pqauth_core::ports::Clock as _;
use pqauth_core::session::{
    AuthMethod, MethodRecord, Session, SessionRows, SessionStore as _, Strength,
};
use pqauth_core::store::{StoreError, TokenDigest};
use pqauth_core::user::User;
use pqauth_credentials::store::{CredentialStore, PendingSignUp, StoredPassword};
use pqauth_credentials::{Credentials, CredentialsConfig};
use pqauth_crypto::password::{Argon2Params, PasswordHash};
use pqauth_crypto::token::{self, TokenKind};
use pqauth_http::{AuthService, Buffered, ClientAddressSource, PeerAddress};
use pqauth_testkit::{FakeEntropy, TestPorts, fixtures, now_or_never};
use pqauth_types::{ChallengeId, DeviceId, Email, Secret, SessionId, Timestamp, UserId};

/// The address of the test client.
pub const CLIENT: &str = "192.0.2.10";

/// The Argon2id parameters of the tests: the smallest that Argon2 accepts.
pub const SMALL: Argon2Params = Argon2Params {
    memory_kib: 8,
    iterations: 1,
    lanes: 1,
};

pub struct World {
    pub ports: TestPorts,
    pub auth: Auth,
    pub service: AuthService,
}

impl World {
    /// A world with the default configuration and the small Argon2id parameters.
    pub fn new() -> Self {
        Self::with(|config| config, |builder| builder)
    }

    pub fn with(
        configure: impl FnOnce(CredentialsConfig) -> CredentialsConfig,
        auth: impl FnOnce(
            pqauth_core::AuthBuilder<
                pqauth_core::BaseUrl,
                pqauth_core::WithStore<pqauth_testkit::MemoryStore>,
            >,
        ) -> pqauth_core::AuthBuilder<
            pqauth_core::BaseUrl,
            pqauth_core::WithStore<pqauth_testkit::MemoryStore>,
        >,
    ) -> Self {
        let ports = TestPorts::new();
        let mut config = CredentialsConfig::default();
        config.argon2 = SMALL;
        let feature = Credentials::new(configure(config), ports.store.clone());
        let auth = auth(
            pqauth_testkit::builder(&ports)
                .unwrap()
                .no_breach_check()
                .feature(feature),
        )
        .build()
        .unwrap();
        let service = AuthService::builder(auth.clone())
            .client_address(ClientAddressSource::Socket)
            .bearer_transport(TrustedOrigins::default())
            .build()
            .unwrap();
        Self {
            ports,
            auth,
            service,
        }
    }

    /// A world with the default configuration, in which `runtime` makes the runtime from
    /// the fake ports.
    pub fn with_runtime<R: pqauth_core::Runtime + 'static>(
        runtime: impl FnOnce(&TestPorts) -> R,
    ) -> Self {
        let ports = TestPorts::new();
        let mut config = CredentialsConfig::default();
        config.argon2 = SMALL;
        let feature = Credentials::new(config, ports.store.clone());
        let auth = pqauth_testkit::builder(&ports)
            .unwrap()
            .runtime(runtime(&ports))
            .no_breach_check()
            .feature(feature)
            .build()
            .unwrap();
        let service = AuthService::builder(auth.clone())
            .client_address(ClientAddressSource::Socket)
            .bearer_transport(TrustedOrigins::default())
            .build()
            .unwrap();
        Self {
            ports,
            auth,
            service,
        }
    }

    /// A world with the default configuration, in which `wrap` makes the store of the
    /// feature from the memory store of the ports.
    pub fn with_store<S: pqauth_credentials::store::CredentialStore + 'static>(
        wrap: impl FnOnce(pqauth_testkit::MemoryStore) -> S,
    ) -> Self {
        let ports = TestPorts::new();
        let mut config = CredentialsConfig::default();
        config.argon2 = SMALL;
        let feature = Credentials::new(config, wrap(ports.store.clone()));
        let auth = pqauth_testkit::builder(&ports)
            .unwrap()
            .no_breach_check()
            .feature(feature)
            .build()
            .unwrap();
        let service = AuthService::builder(auth.clone())
            .client_address(ClientAddressSource::Socket)
            .bearer_transport(TrustedOrigins::default())
            .build()
            .unwrap();
        Self {
            ports,
            auth,
            service,
        }
    }

    /// A world in which `configure` changes the configuration and `wrap` makes the store of
    /// the feature from the memory store of the ports.
    pub fn with_config_and_store<S: pqauth_credentials::store::CredentialStore + 'static>(
        configure: impl FnOnce(CredentialsConfig) -> CredentialsConfig,
        wrap: impl FnOnce(pqauth_testkit::MemoryStore) -> S,
    ) -> Self {
        let ports = TestPorts::new();
        let mut config = CredentialsConfig::default();
        config.argon2 = SMALL;
        let feature = Credentials::new(configure(config), wrap(ports.store.clone()));
        let auth = pqauth_testkit::builder(&ports)
            .unwrap()
            .no_breach_check()
            .feature(feature)
            .build()
            .unwrap();
        let service = AuthService::builder(auth.clone())
            .client_address(ClientAddressSource::Socket)
            .bearer_transport(TrustedOrigins::default())
            .build()
            .unwrap();
        Self {
            ports,
            auth,
            service,
        }
    }

    /// Sends `request` from the peer address [`CLIENT`].
    pub fn send(&self, mut request: Request<Buffered>) -> Response<Buffered> {
        request
            .extensions_mut()
            .insert(PeerAddress(CLIENT.parse().unwrap()));
        now_or_never(self.service.handle(request)).unwrap()
    }

    /// Writes the user `n` with the address `user{n}@example.com`, and gives its identifier.
    /// This write uses no entropy.
    pub fn user(&self, n: u8) -> UserId {
        let id = fixtures::user_id(n);
        let micros = i64::try_from(fixtures::START.as_micros()).unwrap();
        self.ports.store.insert_user(User {
            id,
            email: Some(Email::new(format!("user{n}@example.com"))),
            email_verified_at: Some(Timestamp::from_unix_micros(micros).unwrap()),
            name: Some(format!("User {n}")),
        });
        id
    }

    /// Writes the user `n` as [`World::user`] does, with the password `password`.
    pub fn password_user(&self, n: u8, password: &str) -> UserId {
        let id = self.user(n);
        let hash = pqauth_crypto::password::hash(
            &SMALL,
            &Secret::new(password.to_owned()),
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
        now_or_never(self.ports.store.create_password(id, &row))
            .unwrap()
            .unwrap();
        id
    }

    /// Writes the user `n` with the password `password` and an address that is not verified.
    pub fn unverified_password_user(&self, n: u8, password: &str) -> UserId {
        let id = self.password_user(n, password);
        self.ports.store.insert_user(User {
            id,
            email: Some(Email::new(format!("user{n}@example.com"))),
            email_verified_at: None,
            name: Some(format!("User {n}")),
        });
        id
    }

    /// Gives the time of the fake clock.
    pub fn now(&self) -> Timestamp {
        let micros = i64::try_from(self.ports.clock.now().as_micros()).unwrap();
        Timestamp::from_unix_micros(micros).unwrap()
    }

    /// Gives a browser with a known-device token for `user` (SES-10).
    pub fn known_browser(&self, user: UserId, n: u8) -> Browser {
        let parsed = token::generate(
            TokenKind::KnownDevice,
            &FakeEntropy::with_seed(u64::from(n)),
        )
        .unwrap();
        let token = parsed.expose_secret().to_owned();
        let now = self.now();
        let device = KnownDevice {
            id: DeviceId::new(now, [n; 10]).unwrap(),
            user_id: user,
            token_digest: token::digest(&parsed),
            label: None,
            ip: None,
            created_at: now,
            last_used_at: now,
            expires_at: Timestamp::from_unix_micros(now.unix_micros() + 86_400_000_000).unwrap(),
            skip_second_factor_until: None,
        };
        now_or_never(self.ports.store.create_device(&device))
            .unwrap()
            .unwrap();
        let mut browser = Browser::default();
        browser.cookies.insert(String::from(DEVICE_COOKIE), token);
        browser
    }

    /// Gives a browser with a fresh session of `user`, with the method `password` (SES-5).
    /// The session row comes directly from the store.
    pub fn session_browser(&self, user: UserId, n: u8) -> Browser {
        let parsed = token::generate(
            TokenKind::Session,
            &FakeEntropy::with_seed(1_000 + u64::from(n)),
        )
        .unwrap();
        let now = self.now();
        let later = Timestamp::from_unix_micros(now.unix_micros() + 86_400_000_000).unwrap();
        let session = Session {
            id: SessionId::new(now, [n; 10]).unwrap(),
            user_id: user,
            created_at: now,
            last_seen_at: now,
            idle_expires_at: later,
            absolute_expires_at: later,
            authenticated_at: now,
            assurance: 1,
            fresh_assurance: 1,
            classical: false,
            persistent: true,
            ip: None,
            user_agent: None,
        };
        let rows = SessionRows {
            session,
            token_digest: token::digest(&parsed),
            methods: vec![MethodRecord {
                method: AuthMethod::Password,
                strength: Strength::Symmetric,
                at: now,
            }],
        };
        now_or_never(self.ports.store.create_session(&rows))
            .unwrap()
            .unwrap();
        let mut browser = Browser::default();
        browser.cookies.insert(
            String::from("__Host-pqauth.session"),
            parsed.expose_secret().to_owned(),
        );
        browser
    }

    /// Runs the spawned tasks, and gives the messages of the outbox.
    pub fn messages(&self) -> Vec<OutboundEmail> {
        // A task can spawn a task, for example the mail of a reset request (CRD-5).
        while self.ports.spawner.run_until_idle() > 0 {}
        self.ports.outbox.messages()
    }

    /// Gives the token of the last `VerifyEmail` message.
    pub fn verify_token(&self) -> String {
        let messages = self.messages();
        let Some(OutboundEmail::VerifyEmail(message)) = messages.last() else {
            panic!("the outbox has no VerifyEmail message");
        };
        let query = message.link.split_once('?').unwrap().1;
        query
            .split('&')
            .find_map(|pair| pair.strip_prefix("token="))
            .unwrap()
            .to_owned()
    }
}

/// A browser: it keeps the cookies, and it sends the fetch metadata of a same-origin request.
#[derive(Debug, Default, Clone)]
pub struct Browser {
    pub cookies: BTreeMap<String, String>,
}

impl Browser {
    pub fn cookie(&self, name: &str) -> Option<&str> {
        self.cookies.get(name).map(String::as_str)
    }

    /// Makes a POST request with a JSON body (ARC-7).
    pub fn request(&self, path: &str, body: &str) -> Request<Buffered> {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(CONTENT_TYPE, "application/json")
            .header(ORIGIN, fixtures::BASE_URL)
            .header("sec-fetch-site", "same-origin");
        if !self.cookies.is_empty() {
            let jar: Vec<String> = self
                .cookies
                .iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect();
            request = request.header(COOKIE, jar.join("; "));
        }
        request
            .body(Buffered::from(body.as_bytes().to_vec()))
            .unwrap()
    }

    /// Keeps the cookies of `response`. A cookie with `Max-Age=0` goes away.
    pub fn apply(&mut self, response: &Response<Buffered>) {
        for header in response.headers().get_all(SET_COOKIE) {
            let cookie = SetCookie::parse(header.to_str().unwrap()).unwrap();
            if cookie.max_age == Some(0) {
                self.cookies.remove(&cookie.name);
            } else {
                self.cookies.insert(cookie.name, cookie.value);
            }
        }
    }

    /// Sends a POST request with a JSON body, and keeps the cookies of the response.
    pub fn post(&mut self, world: &World, path: &str, body: &str) -> Response<Buffered> {
        let response = world.send(self.request(path, body));
        self.apply(&response);
        response
    }
}

pub fn text(response: &Response<Buffered>) -> String {
    String::from_utf8_lossy(response.body().bytes()).into_owned()
}

pub fn json(response: &Response<Buffered>) -> serde_json::Value {
    serde_json::from_slice(response.body().bytes()).unwrap()
}

/// Gives the status and the problem code of a problem response.
pub fn problem(response: &Response<Buffered>) -> (u16, String) {
    let code = json(response)["code"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    (response.status().as_u16(), code)
}

/// Gives the error codes that the description of the POST route `path` declares (API-10).
pub fn declared(world: &World, path: &str) -> Vec<&'static str> {
    let route = world
        .auth
        .routes()
        .find(|route| route.path == path)
        .unwrap();
    (route.describe)()
        .errors
        .iter()
        .map(|code| code.as_str())
        .collect()
}

/// A world in which the breach checker fails, and the feature refuses the password then (CRD-7).
pub fn breach_check_down() -> World {
    World::with(
        |mut config| {
            config.reject_on_breach_check_failure = true;
            config
        },
        |builder| builder.breach_checker(pqauth_testkit::FakeBreachChecker::failing()),
    )
}

/// The hook of [`Hooked`]: it gets the memory store and the user.
pub type PasswordHook = Box<dyn Fn(&pqauth_testkit::MemoryStore, UserId) + Send + Sync + 'static>;

/// The second request of a race. The store [`Hooked`] runs it one time, immediately before the
/// next write of a verification link. Thus it comes between the read and the write of the
/// flow (CRD-4).
#[derive(Clone, Default)]
pub struct SecondRequest(Arc<Mutex<Option<LinkHook>>>);

/// The hook of [`SecondRequest`]: it gets the memory store.
type LinkHook = Box<dyn FnOnce(&pqauth_testkit::MemoryStore) + Send + 'static>;

impl SecondRequest {
    pub fn set(&self, request: impl FnOnce(&pqauth_testkit::MemoryStore) + Send + 'static) {
        *self.0.lock().unwrap() = Some(Box::new(request));
    }

    /// Gives `true` if the store ran the request.
    pub fn ran(&self) -> bool {
        self.0.lock().unwrap().is_none()
    }

    fn run(&self, store: &pqauth_testkit::MemoryStore) {
        let request = self.0.lock().unwrap().take();
        if let Some(request) = request {
            request(store);
        }
    }
}

/// A store that runs a hook after each read of a password. The hook gets the memory
/// store and the user. Thus a test can change the row between the read and the write of
/// a flow, as a concurrent request does.
///
/// While `fail_password_writes` is `true`, each write of a password gives
/// `StoreError::Unavailable` and writes no row, as a database that stops does.
///
/// While `fail_password_reads` is `true`, each read of a password gives
/// `StoreError::Unavailable` and runs no hook.
pub struct Hooked {
    pub inner: pqauth_testkit::MemoryStore,
    pub after_find_password: PasswordHook,
    pub fail_password_writes: Arc<AtomicBool>,
    pub fail_password_reads: Arc<AtomicBool>,
    pub second_request: SecondRequest,
}

impl Hooked {
    pub fn new(
        inner: pqauth_testkit::MemoryStore,
        hook: impl Fn(&pqauth_testkit::MemoryStore, UserId) + Send + Sync + 'static,
    ) -> Self {
        Self {
            inner,
            after_find_password: Box::new(hook),
            fail_password_writes: Arc::new(AtomicBool::new(false)),
            fail_password_reads: Arc::new(AtomicBool::new(false)),
            second_request: SecondRequest::default(),
        }
    }

    /// A store that runs `request` before the next write of a verification link.
    pub fn racing(inner: pqauth_testkit::MemoryStore, request: SecondRequest) -> Self {
        Self {
            second_request: request,
            ..Self::new(inner, |_, _| {})
        }
    }

    /// A store with no hook, in which the password writes fail while `switch` is `true`.
    pub fn failing(inner: pqauth_testkit::MemoryStore, switch: Arc<AtomicBool>) -> Self {
        Self {
            inner,
            after_find_password: Box::new(|_, _| {}),
            fail_password_writes: switch,
            fail_password_reads: Arc::new(AtomicBool::new(false)),
            second_request: SecondRequest::default(),
        }
    }

    fn fails(&self) -> bool {
        self.fail_password_writes.load(Ordering::SeqCst)
    }
}

impl CredentialStore for Hooked {
    fn cancel_email_change(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        self.inner.cancel_email_change(user, now)
    }

    fn find_newest_pending_sign_up<'a>(
        &'a self,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<Option<(Challenge, PendingSignUp)>, StoreError>> {
        self.inner.find_newest_pending_sign_up(email)
    }

    fn find_user_by_email<'a>(
        &'a self,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<Option<User>, StoreError>> {
        self.inner.find_user_by_email(email)
    }

    fn find_deleted_user_by_email<'a>(
        &'a self,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<Option<UserId>, StoreError>> {
        self.inner.find_deleted_user_by_email(email)
    }

    fn create_pending_sign_up<'a>(
        &'a self,
        challenge: &'a Challenge,
        pending: &'a PendingSignUp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.inner.create_pending_sign_up(challenge, pending)
    }

    fn replace_pending_sign_up<'a>(
        &'a self,
        challenge: &'a Challenge,
        pending: &'a PendingSignUp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.second_request.run(&self.inner);
        self.inner.replace_pending_sign_up(challenge, pending)
    }

    fn renew_pending_sign_up<'a>(
        &'a self,
        earlier: ChallengeId,
        challenge: &'a Challenge,
        pending: &'a PendingSignUp,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        self.second_request.run(&self.inner);
        self.inner
            .renew_pending_sign_up(earlier, challenge, pending)
    }

    fn find_pending_sign_up<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<'a, Result<Option<(Challenge, PendingSignUp)>, StoreError>> {
        self.inner.find_pending_sign_up(digest)
    }

    fn expire_pending_sign_ups<'a>(
        &'a self,
        email: &'a Email,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.inner.expire_pending_sign_ups(email, now)
    }

    fn create_user_with_password<'a>(
        &'a self,
        user: &'a User,
        password: &'a StoredPassword,
        created_at: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.inner
            .create_user_with_password(user, password, created_at)
    }

    fn find_password(
        &self,
        user: UserId,
    ) -> BoxFuture<'_, Result<Option<StoredPassword>, StoreError>> {
        if self.fail_password_reads.load(Ordering::SeqCst) {
            return Box::pin(async { Err(StoreError::Unavailable) });
        }
        let found = now_or_never(self.inner.find_password(user)).unwrap();
        (self.after_find_password)(&self.inner, user);
        Box::pin(async move { found })
    }

    fn create_password<'a>(
        &'a self,
        user: UserId,
        password: &'a StoredPassword,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        if self.fails() {
            return Box::pin(async { Err(StoreError::Unavailable) });
        }
        self.inner.create_password(user, password)
    }

    fn require_password_reset(
        &self,
        user: UserId,
        at: Timestamp,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        self.inner.require_password_reset(user, at)
    }

    fn rehash_password<'a>(
        &'a self,
        user: UserId,
        old: &'a PasswordHash,
        new: &'a StoredPassword,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        self.inner.rehash_password(user, old, new)
    }

    fn find_user_challenge<'a>(
        &'a self,
        digest: &'a TokenDigest,
        purpose: ChallengePurpose,
    ) -> BoxFuture<'a, Result<Option<Challenge>, StoreError>> {
        self.inner.find_user_challenge(digest, purpose)
    }

    fn mark_email_verified(
        &self,
        user: UserId,
        at: Timestamp,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        self.inner.mark_email_verified(user, at)
    }

    fn replace_password<'a>(
        &'a self,
        user: UserId,
        new: &'a StoredPassword,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        if self.fails() {
            return Box::pin(async { Err(StoreError::Unavailable) });
        }
        self.inner.replace_password(user, new)
    }

    fn replace_unchanged_password<'a>(
        &'a self,
        user: UserId,
        old: &'a pqauth_crypto::password::PasswordHash,
        new: &'a StoredPassword,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        self.inner.replace_unchanged_password(user, old, new)
    }

    fn complete_password_reset<'a>(
        &'a self,
        challenge: pqauth_types::ChallengeId,
        user: UserId,
        password: &'a StoredPassword,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<Option<pqauth_credentials::store::CompletedReset>, StoreError>> {
        if self.fails() {
            return Box::pin(async { Err(StoreError::Unavailable) });
        }
        self.inner
            .complete_password_reset(challenge, user, password, now)
    }

    fn count_passwords_with_pepper_version(
        &self,
        version: u32,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        self.inner.count_passwords_with_pepper_version(version)
    }

    fn complete_password_change<'a>(
        &'a self,
        user: UserId,
        old: &'a PasswordHash,
        new: &'a StoredPassword,
        keep: Option<SessionId>,
    ) -> BoxFuture<'a, Result<Option<Vec<SessionId>>, StoreError>> {
        if self.fails() {
            return Box::pin(async { Err(StoreError::Unavailable) });
        }
        self.inner.complete_password_change(user, old, new, keep)
    }

    fn complete_first_password<'a>(
        &'a self,
        user: UserId,
        password: &'a StoredPassword,
        keep: Option<SessionId>,
    ) -> BoxFuture<'a, Result<Vec<SessionId>, StoreError>> {
        if self.fails() {
            return Box::pin(async { Err(StoreError::Unavailable) });
        }
        self.inner.complete_first_password(user, password, keep)
    }

    fn replace_user_challenge<'a>(
        &'a self,
        challenge: &'a Challenge,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.second_request.run(&self.inner);
        self.inner.replace_user_challenge(challenge)
    }

    fn end_reset_links(
        &self,
        user: UserId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        self.inner.end_reset_links(user, now)
    }

    fn renew_verification_link<'a>(
        &'a self,
        challenge: &'a Challenge,
        email: &'a Email,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        self.second_request.run(&self.inner);
        self.inner.renew_verification_link(challenge, email)
    }

    fn create_email_change<'a>(
        &'a self,
        pending: &'a pqauth_credentials::store::PendingEmailChange,
        verify: &'a Challenge,
        approve: Option<&'a Challenge>,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        self.inner.create_email_change(pending, verify, approve)
    }

    fn find_email_change<'a>(
        &'a self,
        digest: &'a TokenDigest,
    ) -> BoxFuture<
        'a,
        Result<Option<(Challenge, pqauth_credentials::store::PendingEmailChange)>, StoreError>,
    > {
        self.inner.find_email_change(digest)
    }

    fn answer_email_change(
        &self,
        user: UserId,
        challenge: pqauth_types::ChallengeId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<pqauth_credentials::store::EmailChangeStep, StoreError>> {
        self.inner.answer_email_change(user, challenge, now)
    }
}

/// Gives the challenge identifier and the token of the last `DeviceConfirmation` link.
pub fn confirmation_link(world: &World) -> (String, String) {
    let messages = world.messages();
    let Some(OutboundEmail::DeviceConfirmation(message)) = messages.last() else {
        panic!("the outbox has no DeviceConfirmation message: {messages:?}");
    };
    let query = message.link.split_once('?').unwrap().1;
    let value = |name: &str| {
        query
            .split('&')
            .find_map(|pair| pair.strip_prefix(&format!("{name}=")))
            .unwrap()
            .to_owned()
    };
    (value("challenge"), value("token"))
}

/// Answers the device confirmation `challenge` with the link token `token` from `browser`
/// (SES-10).
pub fn confirm_device(
    world: &World,
    browser: &mut Browser,
    challenge: &str,
    token: &str,
) -> Response<Buffered> {
    let body = serde_json::json!({"method": "device_confirmation", "token": token}).to_string();
    browser.post(world, &format!("/v1/challenges/{challenge}/verify"), &body)
}

/// The second request that changes the address of the user 1: it verifies the address, or it
/// writes the address `new`, which is not verified (CRD-4).
pub fn address_changes(
    user: UserId,
    new: Option<&'static str>,
    now: Timestamp,
) -> impl FnOnce(&pqauth_testkit::MemoryStore) + Send + 'static {
    move |store| match new {
        None => {
            let verified = now_or_never(store.mark_email_verified(user, now));
            assert_eq!(verified, Some(Ok(true)));
        }
        Some(new) => store.insert_user(User {
            id: user,
            email: Some(Email::new(new)),
            email_verified_at: None,
            name: None,
        }),
    }
}
