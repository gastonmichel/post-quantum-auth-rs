//! The test world of the OAuth provider: an `Auth` value with the fake ports, the admin
//! feature, the HTTP service, and browsers with a session.
#![allow(dead_code, unreachable_pub)]

pub mod endpoints;
pub mod flow;
pub mod racing;
pub mod tokens;

use core::cell::Cell;
use core::time::Duration;

use http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, ORIGIN};
use http::{Method, Request};
use pqauth_access::RoleBuilder;
use pqauth_admin::store::{AdminStore as _, Target, Written};
use pqauth_admin::{ADMIN_RESOURCES, AccessControl, AdminConfig, AdminFeature};
use pqauth_api_keys::store::{ApiKeyStore as _, StoredApiKey};
use pqauth_api_keys::{ApiKeysConfig, ApiKeysFeature, PermissionSet};
use pqauth_core::events::AuditEvent;
use pqauth_core::limits::{Limit, RateLimits};
use pqauth_core::ports::Clock as _;
use pqauth_core::session::{
    AuthMethod, MethodRecord, SESSION_COOKIE, Session, SessionRows, SessionStore as _, Strength,
};
use pqauth_core::user::{User, UserStore as _};
use pqauth_core::{Auth, AuthBuilder, BaseUrl, Keyring, WithStore};
use pqauth_crypto::token::{self, TokenKind};
use pqauth_http::{AuthService, Buffered, ClientAddressSource, PeerAddress};
use pqauth_oauth_provider::{OAuthProviderConfig, OAuthProviderFeature};
use pqauth_testkit::{
    FakeEntropy, MemoryEventSink, MemoryStore, TestPorts, fixtures, now_or_never,
};
use pqauth_tokens::{TokensConfig, TokensFeature};
use pqauth_two_factor::{TwoFactor, TwoFactorConfig};
use pqauth_types::{ApiKeyId, Email, SessionId, Timestamp, UserId};
use racing::Racing;
use serde_json::{Value, json};

pub type Builder = AuthBuilder<BaseUrl, WithStore<MemoryStore>>;

pub const CLIENTS: &str = "/v1/oauth/clients";
pub const RESOURCES: &str = "/v1/admin/oauth/resources";
/// The issuer of the tokens: the base URL and the mount point.
pub const ISSUER: &str = "https://app.example/auth";

pub const NOT_FOUND: (u16, &str) = (404, "not_found");
pub const DENIED: (u16, &str) = (403, "permission_denied");
pub const CONFLICT: (u16, &str) = (409, "conflict");
pub const UNAUTHENTICATED: (u16, &str) = (401, "unauthenticated");
pub const REAUTHENTICATE: (u16, &str) = (403, "reauthentication_required");
pub const UNAVAILABLE: (u16, &str) = (503, "unavailable");

/// The parts of a world that a test can change.
pub struct Parts {
    pub admin: bool,
    pub config: OAuthProviderConfig,
    pub tokens: TokensConfig,
    pub keyring: Keyring,
    /// The limit of the requests to the token routes of one address.
    pub token_limit: u64,
    /// The seed of the entropy.
    pub seed: u64,
}

pub struct World {
    pub ports: TestPorts,
    pub auth: Auth,
    pub service: AuthService,
    pub events: MemoryEventSink,
    pub racing: Racing,
    rows: Cell<u8>,
}

/// Each resource and each action of the provider. A role has the name of its one permission.
pub fn permissions() -> impl Iterator<Item = (&'static str, &'static str)> {
    ADMIN_RESOURCES
        .iter()
        .filter(|(resource, _)| resource.starts_with("oauth_"))
        .flat_map(|(resource, actions)| actions.iter().map(|action| (*resource, *action)))
}

/// The role `admin`, a role for each permission, and a role for all the other permissions.
fn roles() -> AccessControl {
    let mut access = AccessControl::builder()
        .resources(ADMIN_RESOURCES)
        .role("admin", RoleBuilder::all);
    for (resource, action) in permissions() {
        access = access
            .role(only(resource, action).as_str(), |r| {
                r.allow(resource, [action])
            })
            .role(without(resource, action).as_str(), |r| {
                let others = permissions().filter(|other| *other != (resource, action));
                others.fold(r, |r, (resource, action)| r.allow(resource, [action]))
            });
    }
    access.build().unwrap()
}

pub fn only(resource: &str, action: &str) -> String {
    format!("only_{resource}_{action}")
}

pub fn without(resource: &str, action: &str) -> String {
    format!("without_{resource}_{action}")
}

impl World {
    pub fn new() -> Self {
        Self::with(|parts| {
            parts.config = OAuthProviderConfig::new("/authorize").subject_key_version(1);
        })
    }

    pub fn with(change: impl FnOnce(&mut Parts)) -> Self {
        Self::on(TestPorts::new(), change)
    }

    /// Makes a world with the rows and the clock of `ports`.
    pub fn on(ports: TestPorts, change: impl FnOnce(&mut Parts)) -> Self {
        let mut tokens = TokensConfig::new([]);
        tokens.mount = String::from("/auth");
        let mut setup = Parts {
            admin: true,
            config: OAuthProviderConfig::new("/authorize"),
            tokens,
            keyring: fixtures::keyring(),
            token_limit: 10_000,
            seed: 1,
        };
        change(&mut setup);
        let store = ports.store.clone();
        let events = MemoryEventSink::new();
        let racing = Racing::new(store.clone());
        let many = Limit::new(10_000, Duration::from_mins(1));
        let scopes: PermissionSet = ["oauth_client:list".parse().unwrap()].into_iter().collect();
        let mut builder = pqauth_testkit::builder(&ports)
            .unwrap()
            .entropy(FakeEntropy::with_seed(setup.seed))
            .keyring(setup.keyring)
            .event_sink(events.clone())
            .rate_limits(RateLimits {
                default: many,
                token: Limit::new(setup.token_limit, Duration::from_mins(1)),
                ..RateLimits::default()
            })
            .feature(TwoFactor::new(TwoFactorConfig::default(), store.clone()))
            .feature(TokensFeature::new(setup.tokens, store.clone()))
            .feature(ApiKeysFeature::new(
                ApiKeysConfig::with_fixed_permissions(scopes),
                store.clone(),
            ))
            .feature(OAuthProviderFeature::new(setup.config, racing.clone()));
        if setup.admin {
            let mut config = AdminConfig::default();
            config.access = roles();
            builder = builder.feature(AdminFeature::new(config, store));
        }
        let auth = builder.build().unwrap();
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
            rows: Cell::new(0),
        }
    }

    pub fn at(&self, seconds: i64) -> Timestamp {
        let micros = i64::try_from(self.ports.clock.now().as_micros()).unwrap();
        Timestamp::from_unix_micros(micros + seconds * 1_000_000).unwrap()
    }

    pub fn advance(&self, seconds: u64) {
        self.ports.clock.advance(Duration::from_secs(seconds));
    }

    fn next_row(&self) -> u8 {
        self.rows.set(self.rows.get() + 1);
        self.rows.get()
    }

    /// Writes the user `n` with the global roles `roles`.
    pub fn user(&self, n: u8, roles: &[&str]) -> UserId {
        let user = User {
            id: fixtures::user_id(n),
            email: Some(Email::new(format!("user{n}@example.com"))),
            email_verified_at: Some(self.at(0)),
            name: None,
        };
        let store = &self.ports.store;
        now_or_never(store.create_user(&user, self.at(0)))
            .unwrap()
            .unwrap();
        let roles: Vec<String> = roles.iter().map(|role| (*role).to_owned()).collect();
        let target = Target {
            user: user.id,
            roles: &[],
            authority: None,
            seen: None,
        };
        let written = now_or_never(store.set_global_roles(target, &roles, self.at(0))).unwrap();
        assert_eq!(written, Ok(Written::Done(())));
        user.id
    }

    /// Writes the user `n` with `roles`, and gives a browser with a fresh TOTP proof.
    pub fn administrator(&self, n: u8, roles: &[&str]) -> Browser {
        let user = self.user(n, roles);
        self.session(user, true)
    }

    /// Writes a new session of `user`, with or without a second factor.
    pub fn session(&self, user: UserId, second_factor: bool) -> Browser {
        let n = self.next_row();
        let entropy = FakeEntropy::with_seed(5_000 + u64::from(n));
        let secret = token::generate(TokenKind::Session, &entropy).unwrap();
        let (now, later) = (self.at(0), self.at(365 * 86_400));
        let mut methods = vec![AuthMethod::Password];
        methods.extend(second_factor.then_some(AuthMethod::Totp));
        let assurance = if second_factor { 2 } else { 1 };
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
                classical: false,
                persistent: true,
                ip: None,
                user_agent: None,
            },
            token_digest: token::digest(&secret),
            methods: methods
                .into_iter()
                .map(|method| MethodRecord {
                    method,
                    strength: Strength::Symmetric,
                    at: now,
                })
                .collect(),
        };
        now_or_never(self.ports.store.create_session(&rows))
            .unwrap()
            .unwrap();
        Browser {
            user,
            cookie: Some(secret.expose_secret().to_owned()),
            key: None,
        }
    }

    /// Writes an API key of `user`, and gives a script that sends it.
    pub fn script(&self, user: UserId) -> Browser {
        let n = self.next_row();
        let entropy = FakeEntropy::with_seed(6_000 + u64::from(n));
        let secret = token::generate(TokenKind::ApiKey, &entropy).unwrap();
        let key = StoredApiKey {
            id: ApiKeyId::new(self.at(0), [n; 10]).unwrap(),
            owner_id: user.into(),
            created_by: Some(user),
            name: String::from("Script"),
            display_prefix: String::from("AbCd-_12"),
            scopes: vec![String::from("oauth_client:list")],
            rate_limit: None,
            expires_at: None,
            last_used_at: None,
            created_at: self.at(0),
        };
        let store = &self.ports.store;
        let written = now_or_never(store.create_api_key(&key, &token::digest(&secret), 9));
        assert_eq!(written, Some(Ok(true)));
        Browser {
            user,
            cookie: None,
            key: Some(secret.expose_secret().to_owned()),
        }
    }

    /// Gives the events of the provider.
    pub fn provider_events(&self) -> Vec<AuditEvent> {
        let mut events = self.events.events();
        events.retain(|event| {
            let kind = serde_json::to_value(&event.kind).unwrap();
            kind.as_object()
                .is_some_and(|kind| kind.keys().any(|name| name.starts_with("oauth_")))
        });
        events
    }

    /// Gives the last event of the provider as JSON.
    pub fn last_event(&self) -> Value {
        let event = self.provider_events().pop().expect("an event");
        serde_json::to_value(&event.kind).unwrap()
    }
}

/// A browser with a session, or a script with an API key.
pub struct Browser {
    pub user: UserId,
    cookie: Option<String>,
    key: Option<String>,
}

impl Browser {
    /// A browser with no session.
    pub fn anonymous() -> Self {
        Self {
            user: fixtures::user_id(99),
            cookie: None,
            key: None,
        }
    }

    pub fn send(&self, world: &World, method: &Method, path: &str, body: &Value) -> Answer {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(CONTENT_TYPE, "application/json");
        if let Some(key) = &self.key {
            request = request.header(AUTHORIZATION, format!("Bearer {key}"));
        } else {
            request = request
                .header(ORIGIN, fixtures::BASE_URL)
                .header("sec-fetch-site", "same-origin");
        }
        if let Some(token) = &self.cookie {
            request = request.header(COOKIE, format!("{SESSION_COOKIE}={token}"));
        }
        let body = Buffered::from(body.to_string().into_bytes());
        let mut request = request.body(body).unwrap();
        let address = PeerAddress("192.0.2.10".parse().unwrap());
        request.extensions_mut().insert(address);
        let response =
            now_or_never(world.service.handle(request)).expect("the request waits for nothing");
        Answer {
            status: response.status().as_u16(),
            body: serde_json::from_slice(response.body().bytes()).unwrap_or_default(),
        }
    }

    pub fn get(&self, world: &World, path: &str) -> Answer {
        self.send(world, &Method::GET, path, &json!({}))
    }

    pub fn post(&self, world: &World, path: &str, body: &Value) -> Answer {
        self.send(world, &Method::POST, path, body)
    }

    pub fn patch(&self, world: &World, path: &str, body: &Value) -> Answer {
        self.send(world, &Method::PATCH, path, body)
    }

    pub fn delete(&self, world: &World, path: &str) -> Answer {
        self.send(world, &Method::DELETE, path, &json!({}))
    }

    /// Creates a client, and gives its path and the answer.
    pub fn client(&self, world: &World, body: &Value) -> (String, Value) {
        let answer = self.post(world, CLIENTS, body);
        assert_eq!(answer.status, 200, "{answer:?}");
        let id = answer.body["client"]["client_id"].as_str().unwrap();
        (format!("{CLIENTS}/{id}"), answer.body.clone())
    }

    /// Creates a resource, and gives its path and its identifier.
    pub fn resource(&self, world: &World, identifier: &str) -> (String, String) {
        let body = json!({"identifier": identifier, "name": "API"});
        let answer = self.post(world, RESOURCES, &body);
        assert_eq!(answer.status, 200, "{answer:?}");
        let id = answer.body["id"].as_str().unwrap().to_owned();
        (format!("{RESOURCES}/{id}"), id)
    }
}

/// The status and the JSON body of a response.
#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    pub status: u16,
    pub body: Value,
}

impl Answer {
    pub fn code(&self) -> (u16, &str) {
        (self.status, self.body["code"].as_str().unwrap_or_default())
    }

    /// Gives the field and the code of each field error of a `validation_failed`.
    pub fn fields(&self) -> Vec<(&str, &str)> {
        assert_eq!(self.code(), (422, "validation_failed"), "{:?}", self.body);
        let errors = self.body["errors"].as_array();
        errors
            .into_iter()
            .flatten()
            .map(|error| {
                (
                    error["field"].as_str().unwrap(),
                    error["code"].as_str().unwrap(),
                )
            })
            .collect()
    }
}

/// A correct body of a confidential client with each grant.
pub fn confidential() -> Value {
    json!({
        "name": "Web",
        "token_endpoint_auth_method": "client_secret_basic",
        "grant_types": ["authorization_code", "refresh_token", "client_credentials"],
        "redirect_uris": ["https://app.example.com/callback"],
    })
}

/// A correct body of a public client.
pub fn public() -> Value {
    json!({
        "name": "Native",
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"],
        "redirect_uris": ["http://127.0.0.1/callback"],
    })
}

/// A correct body of a pair-wise client.
pub fn pairwise() -> Value {
    with(confidential(), "subject_type", json!("pairwise"))
}

/// Gives `body` with one different field.
pub fn with(mut body: Value, field: &str, value: Value) -> Value {
    body[field] = value;
    body
}
