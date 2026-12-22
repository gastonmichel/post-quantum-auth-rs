//! The test world of the passkeys: an `Auth` value with the fake ports, the feature, the HTTP
//! service and clients with a session.
#![allow(dead_code, unreachable_pub)]

pub mod authenticator;
pub mod hooks;

use core::time::Duration;

use http::header::{CONTENT_TYPE, COOKIE, ORIGIN};
use http::{Method, Request, Response};
use pqauth_core::events::AuditEvent;
use pqauth_core::mail::{DeliveryError, Mailer, OutboundEmail};
use pqauth_core::ports::{BoxFuture, Clock as _};
use pqauth_core::session::{
    AuthMethod, MethodRecord, Session, SessionRows, SessionStore as _, Strength,
};
use pqauth_core::user::User;
use pqauth_core::{Auth, AuthBuilder, BaseUrl, WithStore};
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
    pub ports: TestPorts,
    pub auth: Auth,
    pub service: AuthService,
    pub events: MemoryEventSink,
    /// The steps that the store of the feature runs between two calls.
    pub hooks: Hooks,
}

impl World {
    pub fn new() -> Self {
        Self::with(|_| {})
    }

    /// Makes a world with a change of the configuration.
    pub fn with(change: impl FnOnce(&mut PasskeysConfig)) -> Self {
        Self::instance(change, false)
    }

    /// Makes a world with a mailer that fails each message.
    pub fn with_failing_mailer() -> Self {
        Self::instance(|_| {}, true)
    }

    fn instance(change: impl FnOnce(&mut PasskeysConfig), failing_mailer: bool) -> Self {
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
        let auth = builder.feature(feature).build().unwrap();
        let service = AuthService::builder(auth.clone())
            .client_address(ClientAddressSource::Socket)
            .mount("/auth")
            .build()
            .unwrap();
        Self {
            ports,
            auth,
            service,
            events,
            hooks,
        }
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
