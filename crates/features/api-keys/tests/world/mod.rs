//! The test world of the API keys: an `Auth` value with the fake ports, the feature, the HTTP
//! service, clients with a session and clients with a key.
#![allow(dead_code, unreachable_pub)]

pub mod accounts;

use core::time::Duration;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, ORIGIN};
use http::{Method, Request, Response};
use pqauth_access::PermissionSet;
use pqauth_api_keys::store::ApiKeyStore as _;
use pqauth_api_keys::{ApiKeysConfig, ApiKeysFeature, PermissionsError, UserPermissions};
use pqauth_core::contracts::{Bearer, Contracts, KeyAction, KeyOwner, KeyOwnerPolicy};
use pqauth_core::events::AuditEvent;
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::limits::{Limit, RateLimits};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::operation::OperationId;
use pqauth_core::ports::{BoxFuture, Clock as _};
use pqauth_core::route::Route;
use pqauth_core::session::{
    AuthMethod, MethodRecord, Session, SessionRows, SessionStore as _, Strength,
};
use pqauth_core::user::User;
use pqauth_core::{Auth, AuthBuilder, AuthError, BaseUrl, Caller, Cx, ErrorCode, WithStore};
use pqauth_crypto::token::{self, SecretToken, TokenKind};
use pqauth_http::{AuthService, Buffered, ClientAddressSource, PeerAddress};
use pqauth_testkit::{
    FakeEntropy, MemoryEventSink, MemoryStore, TestPorts, fixtures, now_or_never,
};
use pqauth_types::{ApiKeyId, Email, PrincipalId, PrincipalKind, SessionId, Timestamp, UserId};
use serde_json::{Value, json};

pub type Builder = AuthBuilder<BaseUrl, WithStore<MemoryStore>>;

/// One day in seconds.
pub const DAY: u64 = 86_400;

/// The permissions of the users, which a test changes.
#[derive(Clone, Default)]
pub struct Users {
    held: Arc<Mutex<BTreeMap<UserId, PermissionSet>>>,
    /// `Failed`: the callback gives an error. `Silent`: it does not answer.
    pub state: Arc<Mutex<State>>,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum State {
    #[default]
    Ready,
    Failed,
    Silent,
}

impl Users {
    pub fn give(&self, user: UserId, permissions: &[&str]) {
        self.held.lock().unwrap().insert(user, set(permissions));
    }

    pub fn set_state(&self, state: State) {
        *self.state.lock().unwrap() = state;
    }
}

impl UserPermissions for Users {
    fn permissions(&self, user: UserId) -> BoxFuture<'_, Result<PermissionSet, PermissionsError>> {
        Box::pin(async move {
            let state = *self.state.lock().unwrap();
            match state {
                State::Ready => Ok(self
                    .held
                    .lock()
                    .unwrap()
                    .get(&user)
                    .cloned()
                    .unwrap_or_default()),
                State::Failed => Err(PermissionsError),
                State::Silent => core::future::pending().await,
            }
        })
    }
}

pub fn set(permissions: &[&str]) -> PermissionSet {
    permissions.iter().map(|p| p.parse().unwrap()).collect()
}

pub fn organization() -> PrincipalKind {
    "organization".parse().unwrap()
}

/// The users who can do only one action with the keys of an organization.
pub const ONE_ACTION: [(u8, KeyAction); 4] = [
    (41, KeyAction::Create),
    (42, KeyAction::Read),
    (43, KeyAction::Update),
    (44, KeyAction::Delete),
];

/// A policy for the kind `organization`, as a later feature gives it. The manager is one user,
/// who can give the scope `project:read`. Each user of [`ONE_ACTION`] can do one action.
#[derive(Clone)]
pub struct Organizations {
    pub manager: UserId,
}

impl KeyOwnerPolicy for Organizations {
    fn kind(&self) -> PrincipalKind {
        organization()
    }

    fn can_manage<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        caller: UserId,
        _owner: &'a KeyOwner,
        action: KeyAction,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        let one = ONE_ACTION.map(|(n, action)| (fixtures::user_id(n), action));
        let permitted = caller == self.manager || one.contains(&(caller, action));
        Box::pin(async move { Ok(permitted) })
    }

    /// A caller who cannot do the action gives no scope.
    fn grantable<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        caller: UserId,
        owner: &'a KeyOwner,
        action: KeyAction,
        _scopes: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<String>, AuthError>> {
        Box::pin(async move {
            let permitted = self.can_manage(cx, caller, owner, action).await?;
            Ok(permitted
                .then(|| String::from("project:read"))
                .into_iter()
                .collect())
        })
    }

    /// The answer has one more scope. The feature must not give it to the key.
    fn effective<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _owner: &'a KeyOwner,
        scopes: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<String>, AuthError>> {
        let more = [String::from("project:delete")];
        Box::pin(async move { Ok([scopes, &more].concat()) })
    }

    fn notice_recipients<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        _owner: &'a KeyOwner,
        created_by: Option<UserId>,
    ) -> BoxFuture<'a, Result<Vec<User>, AuthError>> {
        Box::pin(async move {
            let user = created_by.unwrap_or(self.manager);
            Ok(cx
                .auth()
                .store()
                .find_user(user)
                .await?
                .into_iter()
                .collect())
        })
    }
}

impl Feature for Organizations {
    fn id(&self) -> FeatureId {
        FeatureId::Organizations
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        reg.key_owner_policy(Arc::new(self.clone()));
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

pub struct World {
    pub ports: TestPorts,
    pub auth: Auth,
    pub service: AuthService,
    pub events: MemoryEventSink,
    pub users: Users,
}

impl World {
    pub fn new() -> Self {
        Self::with(|_| {}, |builder| builder)
    }

    /// Makes a world with a change of the configuration and of the builder.
    pub fn with(
        change: impl FnOnce(&mut ApiKeysConfig),
        configure: impl FnOnce(Builder) -> Builder,
    ) -> Self {
        Self::instance(TestPorts::new(), 1, Users::default(), change, configure)
    }

    /// Makes a world where one client address can create many keys in one minute (ARC-7).
    pub fn with_many_creations(change: impl FnOnce(&mut ApiKeysConfig)) -> Self {
        Self::with(change, |builder| {
            builder.rate_limits(RateLimits {
                send: Limit::new(100, Duration::from_mins(1)),
                ..RateLimits::default()
            })
        })
    }

    /// Makes the instance `n` of a deployment. Each instance has its own entropy.
    pub fn instance(
        ports: TestPorts,
        n: u64,
        users: Users,
        change: impl FnOnce(&mut ApiKeysConfig),
        configure: impl FnOnce(Builder) -> Builder,
    ) -> Self {
        let mut config = ApiKeysConfig::with_permissions(users.clone());
        change(&mut config);
        let events = MemoryEventSink::new();
        let builder = pqauth_testkit::builder(&ports)
            .unwrap()
            .entropy(FakeEntropy::with_seed(n))
            .event_sink(events.clone())
            .feature(ApiKeysFeature::new(config, ports.store.clone()));
        let auth = configure(builder).build().unwrap();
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
            users,
        }
    }

    pub fn now(&self) -> Timestamp {
        let micros = i64::try_from(self.ports.clock.now().as_micros()).unwrap();
        Timestamp::from_unix_micros(micros).unwrap()
    }

    /// Gives the time now plus `seconds`.
    pub fn later(&self, seconds: u64) -> Timestamp {
        let by = i64::try_from(seconds).unwrap() * 1_000_000;
        Timestamp::from_unix_micros(self.now().unix_micros() + by).unwrap()
    }

    pub fn advance(&self, seconds: u64) {
        self.ports.clock.advance(Duration::from_secs(seconds));
    }

    /// Runs the mail jobs, and gives the messages.
    pub fn messages(&self) -> Vec<OutboundEmail> {
        self.ports.spawner.run_until_idle();
        self.ports.outbox.messages()
    }

    /// Gives the address and the expiry time of each expiry notice.
    pub fn notices(&self) -> Vec<(String, Timestamp)> {
        let messages = self.messages().into_iter();
        messages
            .filter_map(|message| match message {
                OutboundEmail::ApiKeyExpiring(notice) => {
                    Some((notice.to.as_str().to_owned(), notice.expires_at))
                }
                _ => None,
            })
            .collect()
    }

    pub fn maintain(&self) {
        now_or_never(self.auth.maintenance()).unwrap().unwrap();
    }

    /// Writes the user `n` with the permissions `project:read` and `project:update`, and gives
    /// a client with a fresh session.
    pub fn client(&self, n: u8) -> Client {
        let user = fixtures::user_id(n);
        self.ports.store.insert_user(User {
            id: user,
            email: Some(Email::new(format!("user{n}@example.com"))),
            email_verified_at: Some(self.now()),
            name: Some(format!("User {n}")),
        });
        self.users.give(user, &["project:read", "project:update"]);
        self.session(user, n)
    }

    /// Writes a new session of `user`, which lives 1,000 days.
    pub fn session(&self, user: UserId, n: u8) -> Client {
        let now = self.now();
        let seed = u64::try_from(now.unix_micros()).unwrap() + u64::from(n);
        let secret = token::generate(TokenKind::Session, &FakeEntropy::with_seed(seed)).unwrap();
        let later = self.later(1_000 * DAY);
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

    /// Writes the principal `n` of the kind `organization`.
    pub fn organization(&self, n: u8) -> PrincipalId {
        let id = PrincipalId::from(fixtures::user_id(n));
        self.ports.store.insert_principal(id, organization());
        id
    }

    pub fn send(&self, mut request: Request<Buffered>) -> Response<Buffered> {
        request
            .extensions_mut()
            .insert(PeerAddress("192.0.2.10".parse().unwrap()));
        now_or_never(self.service.handle(request)).expect("the request waits for nothing")
    }

    /// Sends a request with the key `key`, as a script does.
    pub fn with_key(&self, method: Method, path: &str, key: &str) -> Response<Buffered> {
        self.with_key_and_cookie(method, path, key, None)
    }

    pub fn with_key_and_cookie(
        &self,
        method: Method,
        path: &str,
        key: &str,
        session: Option<&Client>,
    ) -> Response<Buffered> {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/auth{path}"))
            .header(CONTENT_TYPE, "application/json")
            .header(AUTHORIZATION, format!("Bearer {key}"));
        if let Some(client) = session {
            request = request.header(COOKIE, client.cookie());
        }
        self.send(request.body(Buffered::from(b"{}".to_vec())).unwrap())
    }

    /// Asks for the identity of `key`.
    pub fn identity(&self, key: &str) -> Response<Buffered> {
        self.with_key(Method::GET, "/v1/identity", key)
    }

    /// Gives the bearer of `key` as a route of the application gets it.
    pub fn bearer(&self, key: &str) -> Result<Option<Bearer>, AuthError> {
        let caller = Caller {
            api_key: Some(pqauth_types::Secret::new(key.to_owned())),
            ..Caller::default()
        };
        let cx = now_or_never(Cx::resolve(&self.auth, caller)).unwrap()?;
        assert!(cx.session().is_none());
        Ok(cx.bearer().cloned())
    }

    /// Gives the scopes that `key` has at this time.
    pub fn scopes(&self, key: &str) -> Vec<String> {
        let Some(Bearer::ApiKey { scopes, .. }) = self.bearer(key).unwrap() else {
            panic!("the key has no bearer");
        };
        scopes
    }

    pub fn last_used_at(&self, owner: UserId, id: ApiKeyId) -> Option<Timestamp> {
        let found = self.ports.store.find_api_key(owner.into(), id);
        now_or_never(found).unwrap().unwrap().unwrap().last_used_at
    }

    /// Gives the events of the API keys.
    pub fn key_events(&self) -> Vec<AuditEvent> {
        let mut events = self.events.events();
        events.retain(|event| format!("{:?}", event.kind).starts_with("ApiKey"));
        events
    }
}

/// A client with a session.
#[derive(Clone)]
pub struct Client {
    pub user: UserId,
    pub session: SessionId,
    pub secret: String,
}

/// A key as its creator knows it.
#[derive(Clone)]
pub struct Key {
    pub id: String,
    pub secret: String,
    pub body: Value,
}

impl Key {
    pub fn id(&self) -> ApiKeyId {
        self.id.parse().unwrap()
    }
}

impl Client {
    fn cookie(&self) -> String {
        format!("__Host-pqauth.session={}", self.secret)
    }

    /// Sends a request with the session cookie, as a browser of the application does.
    pub fn send(&self, world: &World, method: Method, path: &str, body: &Value) -> Answer {
        Answer::of(&self.response(world, method, path, body))
    }

    /// Sends the same request as [`Client::send`], and gives the full response.
    pub fn response(
        &self,
        world: &World,
        method: Method,
        path: &str,
        body: &Value,
    ) -> Response<Buffered> {
        let request = Request::builder()
            .method(method)
            .uri(format!("/auth{path}"))
            .header(CONTENT_TYPE, "application/json")
            .header(ORIGIN, fixtures::BASE_URL)
            .header("sec-fetch-site", "same-origin")
            .header(COOKIE, self.cookie());
        let body = Buffered::from(body.to_string().into_bytes());
        world.send(request.body(body).unwrap())
    }

    pub fn get(&self, world: &World, path: &str) -> Answer {
        self.send(world, Method::GET, path, &json!({}))
    }

    pub fn post(&self, world: &World, body: &Value) -> Answer {
        self.send(world, Method::POST, "/v1/api-keys", body)
    }

    pub fn patch(&self, world: &World, id: &str, body: &Value) -> Answer {
        self.send(world, Method::PATCH, &format!("/v1/api-keys/{id}"), body)
    }

    pub fn delete(&self, world: &World, id: &str) -> Answer {
        let path = format!("/v1/api-keys/{id}");
        self.send(world, Method::DELETE, &path, &json!({}))
    }

    /// Creates a key with `input`, which must be correct.
    pub fn create(&self, world: &World, input: &Value) -> Key {
        self.post(world, input).key()
    }

    /// Creates a key with the scope `project:read` and the default life.
    pub fn key(&self, world: &World) -> Key {
        self.create(world, &json!({"name": "ci", "scopes": ["project:read"]}))
    }

    /// Creates a key that lives `seconds`.
    pub fn key_for(&self, world: &World, seconds: u64) -> Key {
        let expires_at = world.later(seconds);
        let input = json!({"name": "ci", "scopes": ["project:read"], "expires_at": expires_at});
        self.create(world, &input)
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

    /// Gives the field and the code of the first field error of a `validation_failed`.
    pub fn field(&self) -> (&str, &str) {
        assert_eq!(self.code(), (422, "validation_failed"), "{:?}", self.body);
        let error = &self.body["errors"][0];
        (
            error["field"].as_str().unwrap_or_default(),
            error["code"].as_str().unwrap_or_default(),
        )
    }

    pub fn key(&self) -> Key {
        assert_eq!(self.status, 200, "{:?}", self.body);
        Key {
            id: self.body["api_key"]["id"].as_str().unwrap().to_owned(),
            secret: self.body["secret"].as_str().unwrap().to_owned(),
            body: self.body["api_key"].clone(),
        }
    }
}

/// Gives the digest of the text of a key.
pub fn digest(secret: &str) -> pqauth_core::store::TokenDigest {
    token::digest(&SecretToken::parse(TokenKind::ApiKey, secret).unwrap())
}
