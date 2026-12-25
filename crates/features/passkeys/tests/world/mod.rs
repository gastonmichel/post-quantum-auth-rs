//! The test world of the passkeys: an `Auth` value with the fake ports, the feature, the HTTP
//! service and clients with a session.
#![allow(dead_code, unreachable_pub)]

pub mod authenticator;
pub mod hooks;
pub mod sign_up;

use core::sync::atomic::{AtomicBool, Ordering};
use core::time::Duration;
use std::sync::Arc;

use http::header::{CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE};
use http::{Method, Request, Response};
use pqauth_codec::base64url;
use pqauth_codec::origin::TrustedOrigins;
use pqauth_core::contracts::{
    Authenticated, Contracts, FactorKind, FirstFactorStatus, GateDecision, SecondFactorRequirement,
    SecondFactorRule, SecondFactorStatus, SignInGate,
};
use pqauth_core::events::AuditEvent;
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::mail::{DeliveryError, Mailer, OutboundEmail};
use pqauth_core::operation::OperationId;
use pqauth_core::ports::{BoxFuture, Clock as _};
use pqauth_core::route::Route;
use pqauth_core::session::{
    AuthMethod, MethodRecord, Session, SessionRows, SessionStore as _, Strength,
};
use pqauth_core::user::User;
use pqauth_core::{Auth, AuthBuilder, AuthError, BaseUrl, Cx, ErrorCode, WithStore};
use pqauth_crypto::token::{self, TokenKind};
use pqauth_http::{AuthService, Buffered, ClientAddressSource, PeerAddress};
use pqauth_passkeys::store::{PasskeyStore as _, StoredPasskey};
use pqauth_passkeys::{PasskeysConfig, PasskeysFeature};
use pqauth_testkit::{
    FakeEntropy, MemoryEventSink, MemoryStore, TestPorts, fixtures, now_or_never,
};
use pqauth_types::{Email, SessionId, Timestamp, UserId};
use serde_json::{Value, json};

pub use authenticator::Authenticator;
pub use hooks::Hooks;

pub type Builder = AuthBuilder<BaseUrl, WithStore<MemoryStore>>;

/// One day in seconds.
pub const DAY: u64 = 86_400;

pub struct World {
    /// `true` while each user has a sign-in method outside the passkeys, for example a
    /// password. The default is `true`.
    pub other_method: Arc<AtomicBool>,
    pub ports: TestPorts,
    pub auth: Auth,
    pub service: AuthService,
    pub events: MemoryEventSink,
    /// The steps that the store of the feature runs between two calls.
    pub hooks: Hooks,
    /// The fake two-factor feature of [`World::with_passkey_factor`] (PKY-12).
    pub factor: PasskeyFactor,
}

impl World {
    pub fn new() -> Self {
        Self::with(|_| {})
    }

    /// Makes a world with a change of the configuration.
    pub fn with(change: impl FnOnce(&mut PasskeysConfig)) -> Self {
        Self::instance(change, false, false, false)
    }

    /// Makes a world with a mailer that fails each message.
    pub fn with_failing_mailer() -> Self {
        Self::instance(|_| {}, true, false, false)
    }

    /// Makes a world with a gate that asks each sign-in for a TOTP code (TFA-8).
    pub fn with_second_factor() -> Self {
        Self::instance(|_| {}, false, true, false)
    }

    /// Makes a world with a fake two-factor feature that asks each sign-in after an email link
    /// for a passkey (PKY-12).
    pub fn with_passkey_factor() -> Self {
        Self::instance(|_| {}, false, false, true)
    }

    /// Makes a world with the fake two-factor feature and a change of the configuration.
    pub fn with_passkey_factor_and(change: impl FnOnce(&mut PasskeysConfig)) -> Self {
        Self::instance(change, false, false, true)
    }

    fn instance(
        change: impl FnOnce(&mut PasskeysConfig),
        failing_mailer: bool,
        second_factor: bool,
        passkey_factor: bool,
    ) -> Self {
        let ports = TestPorts::new();
        let mut config = PasskeysConfig::new("Example");
        change(&mut config);
        let events = MemoryEventSink::new();
        let mut builder = pqauth_testkit::builder(&ports)
            .unwrap()
            .entropy(FakeEntropy::with_seed(1))
            .event_sink(events.clone());
        if failing_mailer {
            builder = builder.mailer(FailingMailer);
        }
        let hooks = Hooks::default();
        let store = hooks::HookedStore {
            inner: ports.store.clone(),
            hooks: hooks.clone(),
        };
        let feature = PasskeysFeature::new(config, builder.base_url_value(), store);
        let other_method = Arc::new(AtomicBool::new(true));
        let other = OtherMethod(other_method.clone());
        let mut builder = builder.feature(feature).feature(other);
        if second_factor {
            builder = builder.feature(AskTotp);
        }
        let factor = PasskeyFactor::default();
        if passkey_factor {
            builder = builder.feature(factor.clone());
        }
        let auth = builder.build().unwrap();
        let service = AuthService::builder(auth.clone())
            .client_address(ClientAddressSource::Socket)
            .bearer_transport(TrustedOrigins::default())
            .mount("/auth")
            .build()
            .unwrap();
        Self {
            other_method,
            ports,
            auth,
            service,
            events,
            hooks,
            factor,
        }
    }

    /// Makes a world where the passkeys are the only sign-in method of each user (PKY-10).
    pub fn passkeys_only() -> Self {
        let world = Self::new();
        world.other_method.store(false, Ordering::SeqCst);
        world
    }

    pub fn now(&self) -> Timestamp {
        let micros = i64::try_from(self.ports.clock.now().as_micros()).unwrap();
        Timestamp::from_unix_micros(micros).unwrap()
    }

    pub fn advance(&self, seconds: u64) {
        self.ports.clock.advance(Duration::from_secs(seconds));
    }

    /// Runs the mail jobs, and gives the messages.
    pub fn messages(&self) -> Vec<OutboundEmail> {
        self.ports.spawner.run_until_idle();
        self.ports.outbox.messages()
    }

    /// Gives the events of the passkeys.
    pub fn passkey_events(&self) -> Vec<AuditEvent> {
        let mut events = self.events.events();
        events.retain(|event| format!("{:?}", event.kind).starts_with("Passkey"));
        events
    }

    /// Gives the passkeys of `user` in the store.
    pub fn stored(&self, user: UserId) -> Vec<StoredPasskey> {
        now_or_never(self.ports.store.list_passkeys(user))
            .unwrap()
            .unwrap()
    }

    /// Writes the user `n` with an address and a name, and gives a client with a fresh session.
    pub fn client(&self, n: u8) -> Client {
        let user = fixtures::user_id(n);
        self.ports.store.insert_user(User {
            id: user,
            email: Some(Email::new(format!("user{n}@example.com"))),
            email_verified_at: Some(self.now()),
            name: Some(format!("User {n}")),
        });
        self.session(user, n)
    }

    /// Writes a new session of `user`, which lives 1,000 days.
    pub fn session(&self, user: UserId, n: u8) -> Client {
        let now = self.now();
        let seed = u64::try_from(now.unix_micros()).unwrap() + u64::from(n);
        let secret = token::generate(TokenKind::Session, &FakeEntropy::with_seed(seed)).unwrap();
        let micros = now.unix_micros() + 1_000 * 86_400 * 1_000_000;
        let later = Timestamp::from_unix_micros(micros).unwrap();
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
            token_digest: token::digest(&secret),
            methods: vec![MethodRecord {
                method: AuthMethod::Password,
                strength: Strength::Symmetric,
                at: now,
            }],
            session: session.clone(),
        };
        now_or_never(self.ports.store.create_session(&rows))
            .unwrap()
            .unwrap();
        Client {
            user,
            session: session.id,
            secret: secret.expose_secret().to_owned(),
        }
    }

    pub fn send(&self, mut request: Request<Buffered>) -> Response<Buffered> {
        request
            .extensions_mut()
            .insert(PeerAddress("192.0.2.10".parse().unwrap()));
        now_or_never(self.service.handle(request)).expect("the request waits for nothing")
    }
}

/// Gives the user handle of `user` in base64url: the 16 bytes of its identifier (PKY-9).
pub fn user_handle(user: UserId) -> String {
    let hex = user.to_string().replace('-', "");
    let bytes: Vec<u8> = (0..16)
        .map(|n| u8::from_str_radix(hex.get(2 * n..2 * n + 2).unwrap(), 16).unwrap())
        .collect();
    base64url::encode(&bytes)
}

/// The response of a request with no session: the status, the body and each `Set-Cookie`.
#[derive(Debug, Clone)]
pub struct Anonymous {
    pub answer: Answer,
    pub cookies: Vec<String>,
}

impl Anonymous {
    /// Gives the value of the cookie `name` that the response sets, if it sets one.
    pub fn cookie(&self, name: &str) -> Option<String> {
        let prefix = format!("{name}=");
        self.cookies.iter().find_map(|cookie| {
            let value = cookie.strip_prefix(&prefix)?;
            Some(value.split(';').next().unwrap_or_default().to_owned())
        })
    }
}

impl World {
    /// Sends a POST request with no session, as a browser of the application does. `cookie`
    /// is the value of the header `Cookie`.
    pub fn anonymous(&self, path: &str, body: &Value, cookie: Option<&str>) -> Anonymous {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(format!("/auth{path}"))
            .header(CONTENT_TYPE, "application/json")
            .header(ORIGIN, fixtures::BASE_URL)
            .header("sec-fetch-site", "same-origin");
        if let Some(cookie) = cookie {
            request = request.header(COOKIE, cookie);
        }
        let body = Buffered::from(body.to_string().into_bytes());
        let response = self.send(request.body(body).unwrap());
        let cookies = response.headers().get_all(SET_COOKIE).iter();
        Anonymous {
            answer: Answer::of(&response),
            cookies: cookies.map(|v| v.to_str().unwrap().to_owned()).collect(),
        }
    }

    /// Sends a POST request of a native client: no `Origin`, no fetch metadata and no cookie
    /// (API-5).
    pub fn native(&self, path: &str, body: &Value) -> Anonymous {
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("/auth{path}"))
            .header(CONTENT_TYPE, "application/json");
        let body = Buffered::from(body.to_string().into_bytes());
        let response = self.send(request.body(body).unwrap());
        let cookies = response.headers().get_all(SET_COOKIE).iter();
        Anonymous {
            answer: Answer::of(&response),
            cookies: cookies.map(|v| v.to_str().unwrap().to_owned()).collect(),
        }
    }

    /// Asks for the options of a passkey sign-in (PKY-10).
    pub fn sign_in_options(&self) -> Anonymous {
        self.anonymous("/v1/sign-in/passkey/options", &json!({}), None)
    }

    /// Sends the assertion `credential` with the passkey cookie `cookie` (PKY-10).
    pub fn sign_in_verify(&self, credential: &Value, cookie: Option<&str>) -> Anonymous {
        let cookie = cookie.map(|value| format!("__Host-pqauth.passkey={value}"));
        let body = json!({"credential": credential});
        self.anonymous("/v1/sign-in/passkey/verify", &body, cookie.as_deref())
    }

    /// Signs in with a passkey of `authenticator` for `user` in a browser, and gives the
    /// response of the verify route.
    pub fn passkey_sign_in(&self, authenticator: &Authenticator, user: UserId) -> Anonymous {
        let options = self.sign_in_options();
        assert_eq!(options.answer.status, 200, "{:?}", options.answer.body);
        let cookie = options.cookie("__Host-pqauth.passkey");
        let handle = user_handle(user);
        let credential = authenticator.get(&options.answer.body, Some(&handle));
        self.sign_in_verify(&credential, cookie.as_deref())
    }
}

/// A feature with a sign-in method outside the passkeys, for example a password. The value
/// tells if each user has it.
struct OtherMethod(Arc<AtomicBool>);

impl FirstFactorStatus for OtherMethod {
    fn feature(&self) -> FeatureId {
        FeatureId::Credentials
    }

    fn has_first_factor<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        let has = self.0.load(Ordering::SeqCst);
        Box::pin(async move { Ok(has) })
    }
}

impl Feature for OtherMethod {
    fn id(&self) -> FeatureId {
        FeatureId::Credentials
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.first_factor_status(Arc::new(Self(self.0.clone())));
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

/// A fake two-factor feature: its gate asks each sign-in for a TOTP code (TFA-8).
pub struct AskTotp;

impl SignInGate for AskTotp {
    fn check<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _attempt: &'a Authenticated,
    ) -> BoxFuture<'a, Result<GateDecision, AuthError>> {
        Box::pin(async { Ok(GateDecision::Challenge(vec![FactorKind::Totp])) })
    }
}

impl Feature for AskTotp {
    fn id(&self) -> FeatureId {
        FeatureId::TwoFactor
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.sign_in_gate(Arc::new(Self));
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

/// A fake two-factor feature (PKY-12). Its gate asks each sign-in after an email link for a
/// passkey. Each user has a second factor. The test selects the rule of TFA-8 and the choice of
/// the passkey as a second factor, which is on by default.
#[derive(Clone, Default)]
pub struct PasskeyFactor {
    /// `true` if a second factor is necessary for each user (TFA-8).
    pub rule: Arc<AtomicBool>,
    /// `true` if each user turned off the passkey as a second factor.
    pub choice_off: Arc<AtomicBool>,
}

impl SignInGate for PasskeyFactor {
    fn check<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        attempt: &'a Authenticated,
    ) -> BoxFuture<'a, Result<GateDecision, AuthError>> {
        let email = attempt.method == AuthMethod::EmailLink;
        Box::pin(async move {
            Ok(if email {
                GateDecision::Challenge(vec![FactorKind::Passkey])
            } else {
                GateDecision::Permit
            })
        })
    }
}

impl SecondFactorStatus for PasskeyFactor {
    fn has_second_factor<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async { Ok(true) })
    }

    fn has_passkey_choice<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        let on = !self.choice_off.load(Ordering::SeqCst);
        Box::pin(async move { Ok(on) })
    }
}

impl SecondFactorRequirement for PasskeyFactor {
    fn rule<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<SecondFactorRule, AuthError>> {
        let rule = if self.rule.load(Ordering::SeqCst) {
            SecondFactorRule::Necessary
        } else {
            SecondFactorRule::NotNecessary
        };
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
        reg.sign_in_gate(Arc::new(self.clone()));
        reg.second_factor_status(Arc::new(self.clone()));
        reg.second_factor_requirement(Arc::new(self.clone()));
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

/// A mailer that fails each message.
struct FailingMailer;

impl Mailer for FailingMailer {
    fn send<'a>(&'a self, _message: &'a OutboundEmail) -> BoxFuture<'a, Result<(), DeliveryError>> {
        Box::pin(async { Err(DeliveryError::Permanent) })
    }
}

/// A client with a session.
#[derive(Clone)]
pub struct Client {
    pub user: UserId,
    pub session: SessionId,
    pub secret: String,
}

impl Client {
    fn cookie(&self) -> String {
        format!("__Host-pqauth.session={}", self.secret)
    }

    /// Sends a request with the session cookie, as a browser of the application does.
    pub fn send(&self, world: &World, method: Method, path: &str, body: &Value) -> Answer {
        let request = Request::builder()
            .method(method)
            .uri(format!("/auth{path}"))
            .header(CONTENT_TYPE, "application/json")
            .header(ORIGIN, fixtures::BASE_URL)
            .header("sec-fetch-site", "same-origin")
            .header(COOKIE, self.cookie());
        let body = Buffered::from(body.to_string().into_bytes());
        Answer::of(&world.send(request.body(body).unwrap()))
    }

    /// Asks for the creation options.
    pub fn options(&self, world: &World) -> Answer {
        self.send(
            world,
            Method::POST,
            "/v1/passkeys/registration/options",
            &json!({}),
        )
    }

    /// Sends the response `credential` with the name `name`.
    pub fn verify(&self, world: &World, credential: &Value, name: Option<&str>) -> Answer {
        let mut body = json!({"credential": credential});
        if let Some(name) = name {
            body["name"] = json!(name);
        }
        self.send(
            world,
            Method::POST,
            "/v1/passkeys/registration/verify",
            &body,
        )
    }

    /// Registers a passkey of `authenticator`, which must succeed. Gives the output.
    pub fn register(&self, world: &World, authenticator: &Authenticator) -> Value {
        let options = self.options(world);
        assert_eq!(options.status, 200, "{:?}", options.body);
        let answer = self.verify(world, &authenticator.create(&options.body), None);
        assert_eq!(answer.status, 200, "{:?}", answer.body);
        answer.body
    }

    pub fn list(&self, world: &World) -> Answer {
        self.send(world, Method::GET, "/v1/passkeys", &json!({}))
    }

    pub fn rename(&self, world: &World, id: &str, name: &str) -> Answer {
        let path = format!("/v1/passkeys/{id}");
        self.send(world, Method::PATCH, &path, &json!({"name": name}))
    }

    pub fn delete(&self, world: &World, id: &str) -> Answer {
        let path = format!("/v1/passkeys/{id}");
        self.send(world, Method::DELETE, &path, &json!({}))
    }
}

/// The status and the JSON body of a response.
#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    pub status: u16,
    pub body: Value,
}

impl Answer {
    pub fn of(response: &Response<Buffered>) -> Self {
        let bytes = response.body().bytes();
        Self {
            status: response.status().as_u16(),
            body: serde_json::from_slice(bytes).unwrap_or_default(),
        }
    }

    pub fn code(&self) -> (u16, &str) {
        (self.status, self.body["code"].as_str().unwrap_or_default())
    }
}
