//! The test world of the tokens feature: an `Auth` value with the fake ports, the feature,
//! the HTTP service, and clients with a session.
#![allow(dead_code, unreachable_pub)]

use core::sync::atomic::{AtomicUsize, Ordering};
use core::time::Duration;
use std::sync::Arc;

use http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, ORIGIN};
use http::{Method, Request, Response};
use pqauth_codec::base64url;
use pqauth_codec::origin::TrustedOrigins;
use pqauth_core::events::{AuditEvent, EventKind};
use pqauth_core::ports::{BoxFuture, Clock as _};
use pqauth_core::session::{
    AuthMethod, MethodRecord, Session, SessionRows, SessionStore as _, Strength,
};
use pqauth_core::signer::{SignInput, Signer, SignerError, SignerKey};
use pqauth_core::user::User;
use pqauth_core::{Auth, AuthBuilder, BaseUrl, Keyring, WithStore};
use pqauth_crypto::sig::{self, Signature, SigningKey, VerifyingKey};
use pqauth_crypto::token::{self, TokenKind};
use pqauth_http::{AuthService, Buffered, ClientAddressSource, PeerAddress};
use pqauth_jose::{Claims, JoseError, KeySet, Verifier};
use pqauth_testkit::{
    FakeClock, FakeEntropy, MemoryEventSink, MemoryStore, TestPorts, fixtures, now_or_never,
};
use pqauth_tokens::store::TokenStore;
use pqauth_tokens::{Audience, AuthTokens as _, Tokens, TokensConfig, TokensFeature};
use pqauth_types::{Email, Secret, SessionId, Timestamp, UserId};
use serde_json::{Map, Value};

/// The audience of most tests. Its tokens live 5 minutes.
pub const API: &str = "https://api.example.com";
/// An audience whose tokens live 1 hour.
pub const REPORTS: &str = "https://reports.example.com";
/// The issuer of the tokens: the base URL and the mount point.
pub const ISSUER: &str = "https://app.example/auth";

pub type Builder = AuthBuilder<BaseUrl, WithStore<MemoryStore>>;

pub struct World {
    pub ports: TestPorts,
    pub auth: Auth,
    pub service: AuthService,
    pub events: MemoryEventSink,
}

pub fn config() -> TokensConfig {
    let reports = Audience::new(REPORTS).lifetime(Duration::from_hours(1));
    let mut config = TokensConfig::new([Audience::new(API), reports]);
    config.mount = String::from("/auth");
    config
}

/// A key ring with the root keys of `versions`.
pub fn keyring(versions: &[u8]) -> Keyring {
    let keys = versions
        .iter()
        .map(|v| (u32::from(*v), Secret::new(vec![*v; 32])));
    Keyring::new(keys).unwrap()
}

impl World {
    pub fn new() -> Self {
        Self::with_config(config())
    }

    pub fn with_config(config: TokensConfig) -> Self {
        Self::instance(TestPorts::new(), 1, config, |builder| builder)
    }

    /// Makes the instance `n` of a deployment with the fake ports `ports`. Each instance has
    /// its own entropy. Thus two instances make different keys.
    pub fn instance(
        ports: TestPorts,
        n: u64,
        config: TokensConfig,
        configure: impl FnOnce(Builder) -> Builder,
    ) -> Self {
        let store = ports.store.clone();
        Self::with_store(ports, n, config, store, configure)
    }

    pub fn with_store(
        ports: TestPorts,
        n: u64,
        config: TokensConfig,
        store: impl TokenStore + 'static,
        configure: impl FnOnce(Builder) -> Builder,
    ) -> Self {
        let events = MemoryEventSink::new();
        let builder = pqauth_testkit::builder(&ports)
            .unwrap()
            .entropy(FakeEntropy::with_seed(n))
            .event_sink(events.clone())
            .feature(TokensFeature::new(config, store));
        let auth = configure(builder).build().unwrap();
        let service = AuthService::builder(auth.clone())
            .client_address(ClientAddressSource::Socket)
            .bearer_transport(TrustedOrigins::default())
            .mount("/auth")
            .build()
            .unwrap();
        Self {
            ports,
            auth,
            service,
            events,
        }
    }

    pub fn now(&self) -> Timestamp {
        let micros = i64::try_from(self.ports.clock.now().as_micros()).unwrap();
        Timestamp::from_unix_micros(micros).unwrap()
    }

    pub fn advance(&self, seconds: u64) {
        self.ports.clock.advance(Duration::from_secs(seconds));
    }

    pub fn tokens(&self) -> Tokens<'_> {
        self.auth.tokens()
    }

    pub fn maintain(&self) {
        now_or_never(self.auth.maintenance()).unwrap().unwrap();
    }

    /// Writes the user `n`, and gives a client with a session of the password and TOTP.
    pub fn client(&self, n: u8) -> Client {
        self.client_with(n, &[AuthMethod::Password, AuthMethod::Totp], 2)
    }

    pub fn client_with(&self, n: u8, methods: &[AuthMethod], assurance: u8) -> Client {
        let user = fixtures::user_id(n);
        self.ports.store.insert_user(User {
            id: user,
            email: Some(Email::new(format!("user{n}@example.com"))),
            email_verified_at: Some(self.now()),
            name: Some(format!("User {n}")),
        });
        self.session(user, n, methods, assurance)
    }

    /// Writes the session `n` of `user`, which lives 100 days.
    pub fn session(&self, user: UserId, n: u8, methods: &[AuthMethod], assurance: u8) -> Client {
        let secret = token::generate(
            TokenKind::Session,
            &FakeEntropy::with_seed(1_000 + u64::from(n)),
        )
        .unwrap();
        let now = self.now();
        let later = Timestamp::from_unix_micros(now.unix_micros() + 100 * 86_400_000_000).unwrap();
        let session = Session {
            id: SessionId::new(now, [n; 10]).unwrap(),
            user_id: user,
            created_at: now,
            last_seen_at: now,
            idle_expires_at: later,
            absolute_expires_at: later,
            authenticated_at: now,
            assurance,
            fresh_assurance: assurance,
            classical: false,
            persistent: true,
            ip: None,
            user_agent: None,
        };
        let methods = methods
            .iter()
            .enumerate()
            .map(|(index, method)| MethodRecord {
                method: *method,
                strength: Strength::Symmetric,
                at: Timestamp::from_unix_micros(now.unix_micros() + i64::try_from(index).unwrap())
                    .unwrap(),
            });
        let rows = SessionRows {
            session: session.clone(),
            token_digest: token::digest(&secret),
            methods: methods.collect(),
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
        block_on(self.service.handle(request))
    }

    /// Sends `GET path` with no credential.
    pub fn get(&self, path: &str) -> Response<Buffered> {
        let request = Request::builder().uri(path);
        self.send(request.body(Buffered::empty()).unwrap())
    }

    /// Gives the key set of the route.
    pub fn key_set(&self) -> KeySet {
        let response = self.get("/auth/v1/jwks");
        assert_eq!(response.status(), 200, "{}", text(&response));
        KeySet::from_json(&text(&response)).unwrap()
    }

    /// Gives the `kid` of each key in the key set.
    pub fn kids(&self) -> Vec<String> {
        let set = self.key_set();
        set.keys().iter().map(|key| key.kid().to_owned()).collect()
    }

    /// Verifies `token` as a service with the identifier `audience` does: with the key set of
    /// the route and `pqauth-jose` (TOK-3).
    pub fn verify_for(&self, token: &str, audience: &str) -> Result<Map<String, Value>, JoseError> {
        verify(token, audience, self.key_set(), self.ports.clock.clone())
    }

    pub fn verify(&self, token: &str) -> Result<Map<String, Value>, JoseError> {
        self.verify_for(token, API)
    }

    /// Issues a token with `mint` for the subject `service`.
    pub fn mint(&self) -> String {
        let minute = Duration::from_mins(1);
        let call = self.tokens();
        let token = now_or_never(call.mint("service", API, Map::new(), minute));
        token.unwrap().unwrap().expose_secret().clone()
    }

    /// Gives the kinds of the events of the signing keys.
    pub fn key_events(&self) -> Vec<AuditEvent> {
        let mut events = self.events.events();
        events.retain(|event| {
            matches!(
                event.kind,
                EventKind::SigningKeyCreated(_) | EventKind::SigningKeyRevoked(_)
            )
        });
        events
    }
}

pub fn verify(
    token: &str,
    audience: &str,
    keys: KeySet,
    clock: FakeClock,
) -> Result<Map<String, Value>, JoseError> {
    let verifier = Verifier::builder()
        .issuer(ISSUER)
        .audience(audience)
        .token_type("at+jwt")
        .keys(keys)
        .clock(Arc::new(clock))
        .build()
        .unwrap();
    let claims: Claims<Map<String, Value>> = verifier.verify(token)?;
    Ok(claims.custom)
}

/// Gives the `kid` in the header of `token`.
pub fn kid_of(token: &str) -> String {
    let header = base64url::decode(token.split('.').next().unwrap()).unwrap();
    let header: Value = serde_json::from_slice(&header).unwrap();
    header["kid"].as_str().unwrap().to_owned()
}

/// A client with a session.
#[derive(Clone)]
pub struct Client {
    pub user: UserId,
    pub session: SessionId,
    pub secret: String,
}

impl Client {
    /// Sends `POST /v1/token` with the session cookie.
    pub fn ask(&self, world: &World, audience: &str) -> Response<Buffered> {
        self.ask_with(
            world,
            &serde_json::json!({ "audience": audience }).to_string(),
        )
    }

    pub fn ask_with(&self, world: &World, body: &str) -> Response<Buffered> {
        let cookie = format!("__Host-pqauth.session={}", self.secret);
        world.send(
            token_request()
                .header(COOKIE, cookie)
                .body(Buffered::from(body.as_bytes().to_vec()))
                .unwrap(),
        )
    }

    /// Asks for a token as a client with no cookies (API-4).
    pub fn ask_with_bearer(&self, world: &World, audience: &str) -> Response<Buffered> {
        let body = serde_json::json!({ "audience": audience }).to_string();
        world.send(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/v1/token")
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, format!("Bearer {}", self.secret))
                .body(Buffered::from(body.into_bytes()))
                .unwrap(),
        )
    }

    /// Gets a token for [`API`].
    pub fn token(&self, world: &World) -> String {
        self.token_for(world, API)
    }

    pub fn token_for(&self, world: &World, audience: &str) -> String {
        let response = self.ask(world, audience);
        assert_eq!(response.status(), 200, "{}", text(&response));
        json(&response)["token"].as_str().unwrap().to_owned()
    }
}

pub fn token_request() -> http::request::Builder {
    Request::builder()
        .method(Method::POST)
        .uri("/auth/v1/token")
        .header(CONTENT_TYPE, "application/json")
        .header(ORIGIN, fixtures::BASE_URL)
        .header("sec-fetch-site", "same-origin")
}

pub fn text(response: &Response<Buffered>) -> String {
    String::from_utf8(response.body().bytes().to_vec()).unwrap()
}

pub fn json(response: &Response<Buffered>) -> Value {
    serde_json::from_str(&text(response)).unwrap()
}

/// Gives the status and the code of a problem response.
pub fn problem(response: &Response<Buffered>) -> (u16, String) {
    let body = json(response);
    let code = body["code"].as_str().unwrap_or_default().to_owned();
    (response.status().as_u16(), code)
}

/// A fake KMS: it holds the private keys `key-1` to `key-3`, and it
/// answers after one more poll, as a network call does (CRY-13).
#[derive(Clone)]
pub struct FakeKms {
    pub calls: Arc<AtomicUsize>,
    /// `true`: each call fails.
    pub down: Arc<core::sync::atomic::AtomicBool>,
    /// `true`: the signature comes from a different key.
    pub wrong: Arc<core::sync::atomic::AtomicBool>,
}

impl FakeKms {
    pub fn new() -> Self {
        Self {
            calls: Arc::default(),
            down: Arc::default(),
            wrong: Arc::default(),
        }
    }

    async fn call(&self, key: SignerKey<'_>) -> Result<SigningKey, SignerError> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let mut waited = false;
        core::future::poll_fn(|cx| {
            if waited {
                return core::task::Poll::Ready(());
            }
            waited = true;
            cx.waker().wake_by_ref();
            core::task::Poll::Pending
        })
        .await;
        if self.down.load(Ordering::Relaxed) {
            return Err(SignerError::Unavailable);
        }
        let SignerKey::External(name) = key else {
            return Err(SignerError::Refused);
        };
        let n = name.strip_prefix("key-").ok_or(SignerError::Refused)?;
        let n: u64 = n.parse().map_err(|_| SignerError::Refused)?;
        let n = n + 50 * u64::from(self.wrong.load(Ordering::Relaxed));
        Ok(sig::generate(&FakeEntropy::with_seed(n)).unwrap())
    }
}

impl Signer for FakeKms {
    fn public_key<'a>(
        &'a self,
        key: SignerKey<'a>,
    ) -> BoxFuture<'a, Result<VerifyingKey, SignerError>> {
        Box::pin(async move { Ok(self.call(key).await?.verifying_key()) })
    }

    fn sign<'a>(
        &'a self,
        key: SignerKey<'a>,
        input: SignInput<'a>,
    ) -> BoxFuture<'a, Result<Signature, SignerError>> {
        Box::pin(async move {
            let key = self.call(key).await?;
            // A KMS that gets the mu makes the same kind of signature as one that gets the
            // message. `cry_13_the_external_mu_is_the_mu_of_the_vectors` shows the mu.
            assert_eq!(input.external_mu()?.len(), 64);
            sig::sign(
                &key,
                input.context(),
                input.message(),
                &FakeEntropy::with_seed(9),
            )
            .map_err(|_| SignerError::Unavailable)
        })
    }
}

/// Runs `future` to its end on this thread. A future that waits must wake its task.
pub fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = core::pin::pin!(future);
    let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
    for _ in 0..1000 {
        if let core::task::Poll::Ready(value) = future.as_mut().poll(&mut cx) {
            return value;
        }
    }
    panic!("the future did not complete");
}
