//! The test world of the admin feature: an `Auth` value with the fake ports and each sign-in
//! method, the HTTP service, and browsers.
#![allow(dead_code, unreachable_pub)]

pub mod racing;

use core::cell::Cell;
use core::time::Duration;
use std::collections::BTreeMap;

use http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE};
use http::{Method, Request, Response};
use pqauth_access::RoleBuilder;
use pqauth_admin::store::{AdminStore as _, StoredBan, StoredUser, Target, Written};
use pqauth_admin::{AccessControl, AdminConfig, AdminFeature};
use pqauth_api_keys::{ApiKeysConfig, ApiKeysFeature, PermissionSet};
use pqauth_core::device::{DEVICE_COOKIE, DeviceStore as _, KnownDevice};
use pqauth_core::events::{AuditEvent, EventKind};
use pqauth_core::limits::{Limit, RateLimits};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::ports::{Clock as _, OutboundMethod, OutboundResponse};
use pqauth_core::session::{
    AuthMethod, MethodRecord, SESSION_COOKIE, Session, SessionRows, SessionStore as _, Strength,
};
use pqauth_core::user::{User, UserStore as _};
use pqauth_core::{Auth, AuthBuilder, BaseUrl, WithStore};
use pqauth_credentials::store::{CredentialStore as _, StoredPassword};
use pqauth_credentials::{Credentials, CredentialsConfig};
use pqauth_crypto::password::{self, Argon2Params};
use pqauth_crypto::token::{self, TokenKind};
use pqauth_http::{AuthService, Buffered, ClientAddressSource, PeerAddress};
use pqauth_oauth_client::store::{Identity, LinkGuard, OAuthClientStore as _};
use pqauth_oauth_client::{GITHUB, OAuthClient, OAuthClientConfig, ProviderConfig};
use pqauth_passwordless::{Passwordless, PasswordlessConfig};
use pqauth_testkit::{
    FakeEntropy, FakeHttpClient, MemoryEventSink, MemoryStore, TestPorts, fixtures, now_or_never,
};
use pqauth_two_factor::{TwoFactor, TwoFactorConfig};
use pqauth_types::{DeviceId, Email, IdentityId, Secret, SessionId, Timestamp, UserId};
use serde_json::{Value, json};

pub use racing::Racing;

pub type Builder = AuthBuilder<BaseUrl, WithStore<MemoryStore>>;

/// The Argon2id parameters of the tests: the smallest that Argon2 accepts.
const SMALL: Argon2Params = Argon2Params {
    memory_kib: 8,
    iterations: 1,
    lanes: 1,
};

pub const PASSWORD: &str = "correct horse battery staple";
pub const REASON: &str = "a private note about spam";

/// The global roles of the tests: `admin` with each permission, `support` with five user actions
/// but not the address, and two small roles.
pub fn roles() -> AccessControl {
    AccessControl::builder()
        .resources(pqauth_admin::ADMIN_RESOURCES)
        .role("admin", RoleBuilder::all)
        .role("support", |r| {
            r.allow("user", ["list", "get", "update", "ban", "set_role"])
        })
        .role("identity", |r| r.allow("user", ["update", "set_email"]))
        .role("sessions", |r| r.allow("session", ["list"]))
        .build()
        .unwrap()
}

pub struct World {
    pub ports: TestPorts,
    pub auth: Auth,
    pub service: AuthService,
    pub events: MemoryEventSink,
    pub racing: Racing,
    sessions: Cell<u8>,
}

fn answer(body: &Value) -> OutboundResponse {
    let json = (
        String::from("content-type"),
        String::from("application/json"),
    );
    OutboundResponse {
        status: 200,
        headers: vec![json],
        body: body.to_string().into_bytes(),
    }
}

/// A fake GitHub with one profile: the subject 7 and the address of the user 2.
fn github() -> FakeHttpClient {
    let token =
        json!({"access_token": "gho", "token_type": "bearer", "scope": "read:user,user:email"});
    let user = json!({"id": 7, "login": "octocat", "name": "Octo", "email": null});
    let emails = json!([{"email": "user2@example.com", "primary": true, "verified": true}]);
    FakeHttpClient::new()
        .answer(
            OutboundMethod::Post,
            "https://github.com/login/oauth/access_token",
            answer(&token),
        )
        .answer(
            OutboundMethod::Get,
            "https://api.github.com/user",
            answer(&user),
        )
        .answer(
            OutboundMethod::Get,
            "https://api.github.com/user/emails",
            answer(&emails),
        )
}

impl World {
    pub fn new() -> Self {
        Self::with(|_| {})
    }

    /// Makes a world with a change of the configuration. The email code is a second factor only
    /// if the administrators can use it.
    pub fn with(change: impl FnOnce(&mut AdminConfig)) -> Self {
        Self::with_codes(false, change)
    }

    /// Makes a world where the email code is a second factor of each user (TFA-6).
    pub fn with_codes(codes: bool, change: impl FnOnce(&mut AdminConfig)) -> Self {
        let mut config = AdminConfig::default();
        config.access = roles();
        change(&mut config);
        let ports = TestPorts::new();
        let store = ports.store.clone();
        let events = MemoryEventSink::new();
        let racing = Racing::new(store.clone());
        let many = Limit::new(1_000, Duration::from_mins(1));
        let mut credentials = CredentialsConfig::default();
        credentials.argon2 = SMALL;
        let secret = Secret::new(String::from("github-secret"));
        let providers = [ProviderConfig::new(GITHUB, "client", secret)];
        let scopes: PermissionSet = ["project:read".parse().unwrap()].into_iter().collect();
        let keys = ApiKeysConfig::with_fixed_permissions(scopes);
        let mut passwordless = PasswordlessConfig::default();
        passwordless.second_factor = codes || config.accept_email_code;
        let auth = pqauth_testkit::builder(&ports)
            .unwrap()
            .entropy(FakeEntropy::with_seed(1))
            .event_sink(events.clone())
            .http_client(github())
            .no_breach_check()
            .rate_limits(RateLimits {
                send: many,
                default: many,
                credential: many,
                identifier: many,
                ..RateLimits::default()
            })
            .feature(AdminFeature::new(config, racing.clone()))
            .feature(Credentials::new(credentials, store.clone()))
            .feature(Passwordless::new(passwordless, store.clone()))
            .feature(OAuthClient::new(
                OAuthClientConfig::new(providers),
                store.clone(),
            ))
            .feature(TwoFactor::new(TwoFactorConfig::default(), store.clone()))
            .feature(ApiKeysFeature::new(keys, store))
            .build()
            .unwrap();
        let service = AuthService::builder(auth.clone())
            .client_address(ClientAddressSource::Socket)
            .build()
            .unwrap();
        Self {
            ports,
            auth,
            service,
            events,
            racing,
            sessions: Cell::new(0),
        }
    }

    pub fn now(&self) -> Timestamp {
        self.at(0)
    }

    /// Gives the time `seconds` after now.
    pub fn at(&self, seconds: i64) -> Timestamp {
        let micros = i64::try_from(self.ports.clock.now().as_micros()).unwrap();
        Timestamp::from_unix_micros(micros + seconds * 1_000_000).unwrap()
    }

    pub fn advance(&self, seconds: u64) {
        self.ports.clock.advance(Duration::from_secs(seconds));
    }

    /// Writes the user `n` with a verified address and the password [`PASSWORD`].
    pub fn user(&self, n: u8) -> UserId {
        let user = User {
            id: fixtures::user_id(n),
            email: Some(Email::new(format!("user{n}@example.com"))),
            email_verified_at: Some(self.now()),
            name: Some(format!("User {n}")),
        };
        let secret = Secret::new(PASSWORD.to_owned());
        let hash = password::hash(&SMALL, &secret, None, &self.ports.entropy()).unwrap();
        let row = StoredPassword {
            hash,
            pepper_version: None,
            reset_required_at: None,
            updated_at: self.now(),
        };
        let store = &self.ports.store;
        let written = store.create_user_with_password(&user, &row, self.now());
        now_or_never(written).unwrap().unwrap();
        user.id
    }

    /// Links the GitHub profile of the fake provider to `user`.
    pub fn link_github(&self, user: UserId) {
        let identity = Identity {
            id: IdentityId::new(self.now(), [1; 10]).unwrap(),
            user_id: user,
            provider: String::from("github"),
            subject: String::from("7"),
            email: None,
            email_verified: true,
            tokens: None,
            created_at: self.now(),
            updated_at: self.now(),
        };
        let browser = self.session(user, Proof::One);
        let guard = LinkGuard::Session(browser.session.unwrap());
        let linked = self.ports.store.link_identity(&identity, &[], guard);
        assert_eq!(now_or_never(linked).unwrap(), Ok(true));
    }

    /// Writes the global roles of `user` directly in the store.
    pub fn give(&self, user: UserId, roles: &[&str]) {
        give(&self.ports.store, user, roles, self.now());
    }

    /// Writes a ban of the application directly in the store.
    pub fn ban(&self, user: UserId, expires_at: Option<Timestamp>) {
        ban(&self.ports.store, user, self.now(), expires_at);
    }

    /// Gives a user for an administrator, as the store has it.
    pub fn stored(&self, user: UserId) -> StoredUser {
        let found = self.ports.store.find_any_user(user, self.now());
        now_or_never(found).unwrap().unwrap().unwrap()
    }

    pub fn roles(&self, user: UserId) -> Vec<String> {
        self.stored(user).roles
    }

    pub fn delete(&self, user: UserId) {
        let deleted = self.ports.store.delete_user(user, self.now());
        assert_eq!(now_or_never(deleted).unwrap(), Ok(true));
    }

    /// Writes the user `n` with `roles`, and gives a browser with a fresh TOTP proof.
    pub fn administrator(&self, n: u8, roles: &[&str]) -> Browser {
        let user = self.user(n);
        self.give(user, roles);
        self.session(user, Proof::Totp)
    }

    /// Writes a new session of `user`, which lives one year.
    pub fn session(&self, user: UserId, proof: Proof) -> Browser {
        self.session_with(user, proof, None)
    }

    /// Writes a session as [`World::session`]. It also has a proof with `older` that is one hour
    /// old.
    pub fn session_with(&self, user: UserId, proof: Proof, older: Option<AuthMethod>) -> Browser {
        let n = self.sessions.get() + 1;
        self.sessions.set(n);
        let secret = token::generate(
            TokenKind::Session,
            &FakeEntropy::with_seed(5_000 + u64::from(n)),
        )
        .unwrap();
        let now = self.now();
        let later = self.at(365 * 86_400);
        let (second, assurance) = match proof {
            Proof::One | Proof::Classical => (None, 1),
            Proof::Totp | Proof::ClassicalTotp => (Some(AuthMethod::Totp), 2),
            Proof::Recovery => (Some(AuthMethod::RecoveryCode), 2),
            Proof::Email => (Some(AuthMethod::EmailCode), 2),
        };
        let classical = matches!(proof, Proof::Classical | Proof::ClassicalTotp);
        let (first, strength) = if classical {
            (AuthMethod::Provider, Strength::Classical)
        } else {
            (AuthMethod::Password, Strength::Symmetric)
        };
        let mut methods = vec![(first, strength)];
        methods.extend(second.map(|method| (method, Strength::Symmetric)));
        let record = |(method, strength)| MethodRecord {
            method,
            strength,
            at: now,
        };
        let older = older.map(|method| MethodRecord {
            method,
            strength: Strength::Symmetric,
            at: self.at(-3600),
        });
        let rows = SessionRows {
            session: Session {
                id: SessionId::new(now, [n; 10]).unwrap(),
                user_id: user,
                created_at: now,
                last_seen_at: now,
                idle_expires_at: later,
                absolute_expires_at: later,
                authenticated_at: now,
                assurance,
                fresh_assurance: assurance,
                classical,
                persistent: true,
                ip: None,
                user_agent: None,
            },
            token_digest: token::digest(&secret),
            methods: methods.into_iter().map(record).chain(older).collect(),
        };
        let written = self.ports.store.create_session(&rows);
        now_or_never(written).unwrap().unwrap();
        let mut browser = Browser::new(user);
        browser.set(SESSION_COOKIE, secret.expose_secret());
        browser.session = Some(rows.session.id);
        browser
    }

    /// Gives a browser that `user` used before (SES-11).
    pub fn known_browser(&self, user: UserId) -> Browser {
        let n = self.sessions.get() + 1;
        self.sessions.set(n);
        let entropy = FakeEntropy::with_seed(9_000 + u64::from(n));
        let secret = token::generate(TokenKind::KnownDevice, &entropy).unwrap();
        let device = KnownDevice {
            id: DeviceId::new(self.now(), [n; 10]).unwrap(),
            user_id: user,
            token_digest: token::digest(&secret),
            label: None,
            ip: None,
            created_at: self.now(),
            last_used_at: self.now(),
            expires_at: self.at(365 * 86_400),
            skip_second_factor_until: None,
        };
        let written = self.ports.store.create_device(&device);
        now_or_never(written).unwrap().unwrap();
        let mut browser = Browser::new(user);
        browser.set(DEVICE_COOKIE, secret.expose_secret());
        browser
    }

    pub fn send(&self, mut request: Request<Buffered>) -> Response<Buffered> {
        let address = PeerAddress("192.0.2.10".parse().unwrap());
        request.extensions_mut().insert(address);
        now_or_never(self.service.handle(request)).expect("the request waits for nothing")
    }

    /// Sends a request with an API key, as a script does.
    pub fn with_key(&self, method: &Method, path: &str, key: &str, body: &Value) -> Answer {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(CONTENT_TYPE, "application/json")
            .header(AUTHORIZATION, format!("Bearer {key}"));
        let body = Buffered::from(body.to_string().into_bytes());
        Answer::of(&self.send(request.body(body).unwrap()))
    }

    /// Runs the spawned tasks, and gives the messages of the outbox.
    pub fn messages(&self) -> Vec<OutboundEmail> {
        while self.ports.spawner.run_until_idle() > 0 {}
        self.ports.outbox.messages()
    }

    /// Gives the events of the admin feature.
    pub fn admin_events(&self) -> Vec<AuditEvent> {
        let mut events = self.events.events();
        events.retain(|event| {
            matches!(
                event.kind,
                EventKind::GlobalRolesChanged(_)
                    | EventKind::UserChanged(_)
                    | EventKind::UserBanned(_)
                    | EventKind::UserUnbanned
            )
        });
        events
    }
}

/// Writes the global roles of `user` directly in `store`.
pub fn give(store: &MemoryStore, user: UserId, roles: &[&str], now: Timestamp) {
    let before = now_or_never(store.find_global_roles(user))
        .unwrap()
        .unwrap();
    let roles: Vec<String> = roles.iter().map(|role| (*role).to_owned()).collect();
    let target = Target {
        user,
        roles: &before,
        authority: None,
        seen: None,
    };
    let written = now_or_never(store.set_global_roles(target, &roles, now)).unwrap();
    assert_eq!(written, Ok(Written::Done(())));
}

/// Writes a ban of the application directly in `store`.
pub fn ban(store: &MemoryStore, user: UserId, now: Timestamp, expires_at: Option<Timestamp>) {
    let roles = now_or_never(store.find_global_roles(user))
        .unwrap()
        .unwrap();
    let target = Target {
        user,
        roles: &roles,
        authority: None,
        seen: None,
    };
    let ban = StoredBan {
        reason: REASON.to_owned(),
        banned_by: None,
        created_at: now,
        expires_at,
    };
    let written = now_or_never(store.ban_user(target, &ban)).unwrap().unwrap();
    assert!(matches!(written, Written::Done(_)));
}

/// The methods of a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proof {
    /// Only a password.
    One,
    /// A password and a TOTP code.
    Totp,
    /// A password and a recovery code.
    Recovery,
    /// A password and an email code (TFA-6).
    Email,
    /// Only a provider (SES-4).
    Classical,
    /// A provider and a TOTP code.
    ClassicalTotp,
}

/// A browser with its cookies.
#[derive(Debug, Clone)]
pub struct Browser {
    pub user: UserId,
    /// The session of [`World::session`].
    pub session: Option<SessionId>,
    cookies: BTreeMap<String, String>,
}

impl Browser {
    pub fn new(user: UserId) -> Self {
        Self {
            user,
            session: None,
            cookies: BTreeMap::new(),
        }
    }

    pub fn set(&mut self, name: &str, value: &str) {
        self.cookies.insert(name.to_owned(), value.to_owned());
    }

    /// Gives `true` if the session of the browser operates.
    pub fn is_signed_in(&mut self, world: &World) -> bool {
        let answer = self.get(world, "/v1/session");
        assert_eq!(answer.status, 200, "{answer:?}");
        answer.body["user"]["id"] == json!(self.user)
    }

    /// Sends a request as a browser of the application does, and keeps the cookies.
    pub fn send(&mut self, world: &World, method: &Method, path: &str, body: &Value) -> Answer {
        let jar = self.cookies.iter();
        let jar: Vec<String> = jar.map(|(name, value)| format!("{name}={value}")).collect();
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(CONTENT_TYPE, "application/json")
            .header(ORIGIN, fixtures::BASE_URL)
            .header("sec-fetch-site", "same-origin");
        if !jar.is_empty() {
            request = request.header(COOKIE, jar.join("; "));
        }
        let body = Buffered::from(body.to_string().into_bytes());
        let response = world.send(request.body(body).unwrap());
        for header in response.headers().get_all(SET_COOKIE) {
            let text = header.to_str().unwrap();
            let (pair, attributes) = text.split_once(';').unwrap();
            let (name, value) = pair.split_once('=').unwrap();
            if attributes.contains("Max-Age=0") {
                self.cookies.remove(name);
            } else {
                self.set(name, value);
            }
        }
        Answer::of(&response)
    }

    pub fn get(&mut self, world: &World, path: &str) -> Answer {
        self.send(world, &Method::GET, path, &json!({}))
    }

    pub fn post(&mut self, world: &World, path: &str, body: &Value) -> Answer {
        self.send(world, &Method::POST, path, body)
    }

    pub fn patch(&mut self, world: &World, user: UserId, body: &Value) -> Answer {
        self.send(world, &Method::PATCH, &user_path(user), body)
    }

    pub fn set_roles(&mut self, world: &World, user: UserId, roles: &[&str]) -> Answer {
        let path = format!("{}/roles", user_path(user));
        self.send(world, &Method::PUT, &path, &json!({"roles": roles}))
    }

    pub fn ban(&mut self, world: &World, user: UserId, body: &Value) -> Answer {
        self.post(world, &ban_path(user), body)
    }

    pub fn unban(&mut self, world: &World, user: UserId) -> Answer {
        self.send(world, &Method::DELETE, &ban_path(user), &json!({}))
    }
}

pub fn user_path(user: UserId) -> String {
    format!("/v1/admin/users/{user}")
}

pub fn ban_path(user: UserId) -> String {
    format!("/v1/admin/users/{user}/ban")
}

/// The status, the `Location` header and the JSON body of a response.
#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    pub status: u16,
    pub location: Option<String>,
    pub body: Value,
}

impl Answer {
    pub fn of(response: &Response<Buffered>) -> Self {
        let location = response.headers().get(http::header::LOCATION);
        Self {
            status: response.status().as_u16(),
            location: location.map(|value| value.to_str().unwrap().to_owned()),
            body: serde_json::from_slice(response.body().bytes()).unwrap_or_default(),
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
}

pub const NOT_FOUND: (u16, &str) = (404, "not_found");
pub const DENIED: (u16, &str) = (403, "permission_denied");
pub const CONFLICT: (u16, &str) = (409, "conflict");
pub const REAUTHENTICATE: (u16, &str) = (403, "reauthentication_required");
pub const DISABLED: (u16, &str) = (403, "account_disabled");
pub const DONE: (u16, &str) = (204, "");

/// One admin route.
pub struct AdminRoute {
    pub method: Method,
    pub path: String,
    /// A correct body.
    pub body: Value,
    pub permission: &'static str,
    /// `true` for a route that changes state.
    pub changes: bool,
    /// `true` for a route that names a user.
    pub target: bool,
}

/// Each admin route, with the user `user` as the target.
pub fn routes(user: UserId) -> Vec<AdminRoute> {
    let one = user_path(user);
    let route = |method, path: &str, body, permission, changes| AdminRoute {
        method,
        path: path.to_owned(),
        body,
        permission,
        changes,
        target: path.starts_with(&one),
    };
    let (roles, ban) = (format!("{one}/roles"), format!("{one}/ban"));
    let none = || json!({});
    vec![
        route(Method::GET, "/v1/admin/users", none(), "list", false),
        route(Method::GET, "/v1/admin/users/count", none(), "list", false),
        route(Method::GET, &one, none(), "get", false),
        route(Method::PATCH, &one, json!({"name": "New"}), "update", true),
        route(Method::PUT, &roles, json!({"roles": []}), "set_role", true),
        route(Method::POST, &ban, json!({"reason": "r"}), "ban", true),
        route(Method::DELETE, &ban, none(), "ban", true),
    ]
}
