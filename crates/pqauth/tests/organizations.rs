//! The organizations together with the API keys: an organization owns keys (AKY-3, ORG-1, ORG-4).
#![cfg(all(
    feature = "credentials",
    feature = "api-keys",
    feature = "organizations"
))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use core::time::Duration;
use std::sync::Arc;

use http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, ORIGIN};
use http::{Method, Request};
use pqauth::api_keys::{ApiKeysConfig, PermissionSet};
use pqauth::limits::{Limit, RateLimits};
use pqauth::mail::OutboundEmail;
use pqauth::organizations::{AccessControl, ORGANIZATION_RESOURCES, OrganizationsConfig};
use pqauth::ports::Clock as _;
use pqauth::prelude::*;
use pqauth::session::{
    AuthMethod, MethodRecord, Session, SessionRows, SessionStore as _, Strength,
};
use pqauth::user::User;
use pqauth_crypto::token::{self, TokenKind};
use pqauth_http::{AuthService, Buffered, ClientAddressSource, PeerAddress};
use pqauth_testkit::{FakeEntropy, MemoryKeyValue, TestPorts, fixtures, now_or_never};
use pqauth_types::{Email, OrganizationId, SessionId, Timestamp, UserId};
use serde_json::{Value, json};

const DAY: u64 = 86_400;
const DENIED: (u16, &str) = (403, "permission_denied");
const NOT_FOUND: (u16, &str) = (404, "not_found");

struct World {
    ports: TestPorts,
    auth: pqauth::Auth,
    service: AuthService,
}

/// A user with a session.
struct Client {
    user: UserId,
    cookie: String,
}

/// The status and the JSON body of a response.
#[derive(Debug)]
struct Answer(u16, Value);

impl Answer {
    fn code(&self) -> (u16, &str) {
        (self.0, self.1["code"].as_str().unwrap_or_default())
    }
}

impl World {
    /// The roles `creator`, `reader`, `updater` and `remover` can do one action with the keys.
    fn new() -> Self {
        let ports = TestPorts::new();
        let mut organizations = OrganizationsConfig::default();
        organizations.access = AccessControl::builder()
            .resources(ORGANIZATION_RESOURCES)
            .resource("project", ["read", "delete"])
            .organization_roles()
            .role("developer", |r| {
                let r = r.allow("project", ["read"]);
                r.allow("api_key", ["create", "read", "update", "delete"])
            })
            .role("creator", |r| {
                r.allow("api_key", ["create"]).allow("project", ["read"])
            })
            .role("reader", |r| r.allow("api_key", ["read"]))
            .role("updater", |r| r.allow("api_key", ["update"]))
            .role("remover", |r| r.allow("api_key", ["delete"]))
            .build()
            .unwrap();
        // The permissions of a user for a key of that user. They have no effect here.
        let own: PermissionSet = ["project:delete".parse().unwrap()].into_iter().collect();
        let many = Limit::new(1_000, Duration::from_mins(1));
        let auth = pqauth::Auth::builder()
            .base_url(fixtures::BASE_URL)
            .unwrap()
            .store(ports.store.clone())
            .keyring(fixtures::keyring())
            .runtime(ports.runtime())
            .entropy(ports.entropy())
            .mailer(ports.outbox.clone())
            .key_value(MemoryKeyValue::new(Arc::new(ports.clock.clone())))
            .rate_limits(RateLimits {
                send: many,
                default: many,
                ..RateLimits::default()
            })
            .no_breach_check()
            .credentials(pqauth::credentials::CredentialsConfig::default())
            .api_keys(ApiKeysConfig::with_fixed_permissions(own))
            .organizations(organizations)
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
        }
    }

    fn now(&self) -> Timestamp {
        let micros = i64::try_from(self.ports.clock.now().as_micros()).unwrap();
        Timestamp::from_unix_micros(micros).unwrap()
    }

    fn advance(&self, seconds: u64) {
        self.ports.clock.advance(Duration::from_secs(seconds));
    }

    fn client(&self, n: u8) -> Client {
        let now = self.now();
        let user = fixtures::user_id(n);
        self.ports.store.insert_user(User {
            id: user,
            email: Some(Email::new(format!("user{n}@example.com"))),
            email_verified_at: Some(now),
            name: None,
        });
        let secret = token::generate(TokenKind::Session, &FakeEntropy::with_seed(n.into()));
        let secret = secret.unwrap();
        let later = now.unix_micros() + 1_000 * 86_400 * 1_000_000;
        let later = Timestamp::from_unix_micros(later).unwrap();
        let rows = SessionRows {
            token_digest: token::digest(&secret),
            methods: vec![MethodRecord {
                method: AuthMethod::Password,
                strength: Strength::Symmetric,
                at: now,
            }],
            session: Session {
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
            },
        };
        let written = now_or_never(self.ports.store.create_session(&rows));
        written.unwrap().unwrap();
        Client {
            user,
            cookie: format!("__Host-pqauth.session={}", secret.expose_secret()),
        }
    }

    fn send(&self, request: http::request::Builder, path: &str, body: &Value) -> Answer {
        let request = request
            .uri(path)
            .header(CONTENT_TYPE, "application/json")
            .extension(PeerAddress("192.0.2.10".parse().unwrap()));
        let body = Buffered::from(body.to_string().into_bytes());
        let response = now_or_never(self.service.handle(request.body(body).unwrap())).unwrap();
        let json = serde_json::from_slice(response.body().bytes()).unwrap_or_default();
        Answer(response.status().as_u16(), json)
    }

    fn with_cookie(&self, by: &Client, method: Method, path: &str, body: &Value) -> Answer {
        let request = Request::builder().method(method);
        let request = request
            .header(ORIGIN, fixtures::BASE_URL)
            .header("sec-fetch-site", "same-origin")
            .header(COOKIE, &by.cookie);
        self.send(request, path, body)
    }

    fn with_key(&self, key: &str, method: Method, path: &str, body: &Value) -> Answer {
        let request = Request::builder().method(method);
        let request = request.header(AUTHORIZATION, format!("Bearer {key}"));
        self.send(request, path, body)
    }

    fn create_organization(&self, owner: &Client) -> OrganizationId {
        let body = json!({"name": "Example", "slug": "example"});
        let created = self.with_cookie(owner, Method::POST, "/v1/organizations", &body);
        assert_eq!(created.0, 200, "{created:?}");
        created.1["id"].as_str().unwrap().parse().unwrap()
    }

    fn join(&self, organization: OrganizationId, client: &Client, roles: &[&str]) {
        let store = &self.ports.store;
        store.insert_membership(organization, client.user, roles, self.now());
    }

    fn create_key(&self, by: &Client, owner: OrganizationId, scopes: &[&str]) -> Answer {
        let body = json!({"name": "ci", "scopes": scopes});
        self.with_cookie(by, Method::POST, &keys_path(owner), &body)
    }

    fn identity(&self, key: &str) -> Answer {
        self.with_key(key, Method::GET, "/v1/identity", &json!({}))
    }

    /// Gives the address of each expiry notice.
    fn notices(&self) -> Vec<String> {
        now_or_never(self.auth.maintenance()).unwrap().unwrap();
        while self.ports.spawner.run_until_idle() > 0 {}
        let messages = self.ports.outbox.messages().into_iter();
        let addresses = messages.filter_map(|message| match message {
            OutboundEmail::ApiKeyExpiring(notice) => Some(notice.to.as_str().to_owned()),
            _ => None,
        });
        addresses.collect()
    }
}

fn keys_path(owner: OrganizationId) -> String {
    format!("/v1/principals/{owner}/api-keys")
}

fn secret(created: &Answer) -> String {
    assert_eq!(created.0, 200, "{created:?}");
    created.1["secret"].as_str().unwrap().to_owned()
}

#[test]
fn aky_3_a_member_manages_the_keys_with_the_permission_of_each_action() {
    let world = World::new();
    let owner = world.client(1);
    let organization = world.create_organization(&owner);
    let created = world.create_key(&owner, organization, &["member:read"]);
    let one = created.1["api_key"]["id"].as_str().unwrap();
    let all = keys_path(organization);
    let one = format!("{all}/{one}");
    let routes = [
        ("creator", Method::POST, &all, 200),
        ("reader", Method::GET, &all, 200),
        ("reader", Method::GET, &one, 200),
        ("updater", Method::PATCH, &one, 200),
        ("remover", Method::DELETE, &one, 204),
    ];
    let eve = world.client(9);
    let body = json!({"name": "new", "scopes": ["project:read"]});
    let roles = ["member", "creator", "reader", "updater", "remover"];
    for (n, role) in (2..).zip(roles) {
        let client = world.client(n);
        world.join(organization, &client, &[role]);
        for (permitted, method, path, status) in &routes {
            let body = if *method == Method::PATCH {
                json!({"name": "new"})
            } else {
                body.clone()
            };
            let outside = world.with_cookie(&eve, method.clone(), path, &body);
            assert_eq!(outside.code(), NOT_FOUND, "{method} {path}");
            let answer = world.with_cookie(&client, method.clone(), path, &body);
            if role == *permitted {
                assert_eq!(answer.0, *status, "{role} {method} {answer:?}");
            } else {
                assert_eq!(answer.code(), NOT_FOUND, "{role} {method}");
            }
        }
    }
}

#[test]
fn aky_3_a_member_gives_only_the_scopes_that_the_member_holds_in_the_organization() {
    let world = World::new();
    let (owner, developer) = (world.client(1), world.client(2));
    let organization = world.create_organization(&owner);
    world.join(organization, &developer, &["developer"]);
    // The user can give project:delete to a key of that user, but not to this key.
    for scope in ["project:delete", "organization:delete", "member:read"] {
        let refused = world.create_key(&developer, organization, &["project:read", scope]);
        assert_eq!(refused.code(), (422, "validation_failed"), "{scope}");
    }
    let created = world.create_key(&developer, organization, &["project:read"]);
    let identity = world.identity(&secret(&created));
    let expected = json!({"id": organization.to_string(), "kind": "organization"});
    assert_eq!(identity.1["principal"], expected);
    assert_eq!(identity.1["scopes"], json!(["project:read"]));
}

#[test]
fn aky_3_a_key_of_an_organization_stays_after_the_creator_leaves() {
    let world = World::new();
    let (owner, developer) = (world.client(1), world.client(2));
    let organization = world.create_organization(&owner);
    world.join(organization, &developer, &["developer"]);
    let key = secret(&world.create_key(&developer, organization, &["project:read"]));
    let before = world.identity(&key);
    assert_eq!(before.0, 200);
    let path = format!("/v1/organizations/{organization}/leave");
    let left = world.with_cookie(&developer, Method::POST, &path, &json!({}));
    assert_eq!(left.0, 204);
    assert_eq!(world.identity(&key).1, before.1);
    let users = world.auth.users();
    let deleted = users.delete(developer.user);
    now_or_never(deleted).unwrap().unwrap();
    assert_eq!(world.identity(&key).1, before.1);
    let list = keys_path(organization);
    let refused = world.with_cookie(&owner, Method::GET, &list, &json!({}));
    assert_eq!(refused.1["api_keys"].as_array().unwrap().len(), 1);
}

#[test]
fn sto_19_a_key_does_not_operate_while_its_organization_is_deleted() {
    let world = World::new();
    let owner = world.client(1);
    let organization = world.create_organization(&owner);
    let key = secret(&world.create_key(&owner, organization, &["member:read"]));
    let organizations = world.auth.organizations();
    now_or_never(organizations.delete(organization))
        .unwrap()
        .unwrap();
    assert_eq!(world.identity(&key).code(), (401, "unauthenticated"));
    let created = world.create_key(&owner, organization, &["member:read"]);
    assert_eq!(created.code(), NOT_FOUND);
    now_or_never(organizations.restore(organization))
        .unwrap()
        .unwrap();
    assert_eq!(world.identity(&key).0, 200);
    now_or_never(organizations.delete(organization))
        .unwrap()
        .unwrap();
    let plan = now_or_never(organizations.plan_purge(organization));
    let plan = plan.unwrap().unwrap();
    for table in ["pqauth_api_keys", "pqauth_api_key_scopes"] {
        let rows = plan.rows().iter().find(|rows| rows.table == table);
        assert_eq!(rows.unwrap().rows, 1, "{table}");
    }
    now_or_never(organizations.purge(plan)).unwrap().unwrap();
    assert_eq!(world.identity(&key).code(), (401, "unauthenticated"));
}

#[test]
fn org_1_an_api_key_gets_permission_denied_on_each_route_of_an_organization() {
    let world = World::new();
    let owner = world.client(1);
    let organization = world.create_organization(&owner);
    let all = ["organization:delete", "organization:update", "member:read"];
    let key = secret(&world.create_key(&owner, organization, &all));
    let member = owner.user.to_string();
    let mut routes = 0;
    for route in world.auth.routes() {
        let is_organization = route.path.starts_with("/v1/organizations")
            || route.path.starts_with("/v1/invitations")
            || route.path == "/v1/session/organization";
        if !is_organization {
            continue;
        }
        routes += 1;
        let path = route.path.replace("{org}", &organization.to_string());
        let path = path.replace("{user}", &member).replace("{id}", &member);
        // The body has the fields of each route. A route ignores an unknown field.
        let body = json!({
            "name": "New", "slug": "new-1", "roles": ["owner"], "permissions": ["member:read"],
            "organization_id": organization.to_string(), "email": "new@example.com",
            "id": member,
        });
        let method = format!("{:?}", route.method).to_uppercase();
        let method: Method = method.parse().unwrap();
        let answer = world.with_key(&key, method.clone(), &path, &body);
        assert_eq!(answer.code(), DENIED, "{method} {path}");
    }
    assert_eq!(routes, 22);
}

#[test]
fn aky_3_the_creator_gets_the_expiry_notice_while_the_creator_is_a_member() {
    for leaves in [false, true] {
        let world = World::new();
        let [first, second, developer, deleted] = [1, 2, 3, 4].map(|n| world.client(n));
        let organization = world.create_organization(&first);
        world.join(organization, &second, &["owner"]);
        world.join(organization, &deleted, &["owner"]);
        world.join(organization, &developer, &["developer"]);
        let users = world.auth.users();
        let delete = users.delete(deleted.user);
        now_or_never(delete).unwrap().unwrap();
        secret(&world.create_key(&developer, organization, &["project:read"]));
        if leaves {
            let path = format!("/v1/organizations/{organization}/leave");
            let left = world.with_cookie(&developer, Method::POST, &path, &json!({}));
            assert_eq!(left.0, 204);
        }
        // The default life of a key is 90 days, and the notice goes out 7 days before its end.
        world.advance(84 * DAY);
        let expected: &[&str] = if leaves {
            &["user1@example.com", "user2@example.com"]
        } else {
            &["user3@example.com"]
        };
        let mut notices = world.notices();
        notices.sort();
        assert_eq!(notices, expected);
    }
}
