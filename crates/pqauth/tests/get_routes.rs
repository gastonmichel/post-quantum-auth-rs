//! No `GET` route changes the store (API-6).
//!
//! The tests read the route table of the code. The table must have each `GET` route of the
//! committed `OpenAPI` document, thus a new route is always in the tests. A new route with a path
//! parameter must have a value in [`World::path`].
#![cfg(all(
    feature = "credentials",
    feature = "passwordless",
    feature = "two-factor",
    feature = "oauth-client",
    feature = "tokens",
    feature = "api-keys",
    feature = "organizations",
    feature = "admin",
    feature = "oauth-provider",
    feature = "passkeys"
))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use core::cell::RefCell;
use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, LOCATION, ORIGIN, SET_COOKIE};
use http::{Request, Response};
use pqauth::admin::AdminConfig;
use pqauth::admin::store::{AdminStore as _, Target, Written};
use pqauth::api_keys::store::ApiKeyStore as _;
use pqauth::api_keys::{ApiKeysConfig, PermissionSet};
use pqauth::challenge::ChallengePurpose;
use pqauth::credentials::CredentialsConfig;
use pqauth::limits::{Limit, RateLimits};
use pqauth::oauth_client::{GITHUB, OAuthClientConfig, ProviderConfig, Secret};
use pqauth::oauth_provider::OAuthProviderConfig;
use pqauth::oauth_provider::store::OAuthProviderStore as _;
use pqauth::organizations::OrganizationsConfig;
use pqauth::passkeys::PasskeysConfig;
use pqauth::passwordless::PasswordlessConfig;
use pqauth::ports::{
    BoxFuture, Clock as _, Counted, KeyValue, KvError, OutboundMethod, OutboundResponse,
};
use pqauth::prelude::*;
use pqauth::session::{
    AuthMethod, MethodRecord, SESSION_COOKIE, Session, SessionRows, SessionStore as _, Strength,
};
use pqauth::tokens::TokensConfig;
use pqauth::two_factor::TwoFactorConfig;
use pqauth::user::{User, UserStore as _};
use pqauth_crypto::digest::pkce_s256;
use pqauth_crypto::token::{self, TokenKind};
use pqauth_http::{AuthService, Buffered, ClientAddressSource, PeerAddress};
use pqauth_testkit::{
    FakeEntropy, FakeHttpClient, MemoryEventSink, MemoryKeyValue, StoreSnapshot, TestPorts,
    changed_tables, fixtures, now_or_never,
};
use pqauth_types::{
    ChallengeId, Email, OAuthClientId, OrganizationId, SessionId, Timestamp, UserId,
};
use serde_json::{Value, json};

const AUTHORIZE: &str = "/oauth2/authorize";
const END_SESSION: &str = "/oauth2/end-session";
const PROVIDER_CALLBACK: &str = "/v1/oauth/callback/{provider}";
const CALLBACK: &str = "https://client.example.com/callback";
/// The client address of each request.
const ADDRESS: &str = "192.0.2.10";
/// The verifier of RFC 7636, appendix B, and its challenge.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
/// The routes that a protocol specifies, and that can have an effect (API-6).
const EXCEPTIONS: [&str; 3] = [AUTHORIZE, END_SESSION, PROVIDER_CALLBACK];

/// A key-value store that keeps the name and the key of each write.
#[derive(Clone)]
struct KeyValueLog {
    store: Arc<MemoryKeyValue>,
    writes: Arc<Mutex<Vec<String>>>,
}

impl KeyValueLog {
    fn log(&self, name: &str, key: &str) {
        self.writes.lock().unwrap().push(format!("{name} {key}"));
    }
}

impl KeyValue for KeyValueLog {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, KvError>> {
        self.store.get(key)
    }
    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        ttl: Duration,
    ) -> BoxFuture<'a, Result<(), KvError>> {
        self.log("set", key);
        self.store.set(key, value, ttl)
    }
    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), KvError>> {
        self.log("delete", key);
        self.store.delete(key)
    }
    fn increment<'a>(
        &'a self,
        key: &'a str,
        window: Duration,
    ) -> BoxFuture<'a, Result<Counted, KvError>> {
        self.log("increment", key);
        self.store.increment(key, window)
    }
}

/// The state of the server: each table of the store with each value, and each other effect.
struct State {
    store: StoreSnapshot,
    /// The other effects: the count of the rows of each one.
    others: BTreeMap<&'static str, usize>,
}

/// Gives the names of the tables and of the other effects that are different.
fn changed(before: &State, after: &State) -> Vec<&'static str> {
    let mut names = changed_tables(&before.store, &after.store);
    let others = after.others.iter();
    names.extend(
        others
            .filter(|(name, count)| before.others[*name] != **count)
            .map(|(name, _)| *name),
    );
    names
}

/// A response, with the state before and after its request.
struct Observed {
    response: Response<Buffered>,
    before: State,
    after: State,
}

impl Observed {
    fn changed(&self) -> Vec<&'static str> {
        changed(&self.before, &self.after)
    }

    /// Gives the count of the new rows of a table. Gives `None` if an earlier row changed.
    fn added(&self, table: &str) -> Option<usize> {
        self.after.store[table].added_since(&self.before.store[table])
    }

    /// Gives the target of the redirect.
    fn location(&self) -> &str {
        assert_eq!(self.response.status(), 303);
        self.response.headers()[LOCATION].to_str().unwrap()
    }
}

/// An application with each feature, and the administrator 1 with a row for each route.
struct World {
    ports: TestPorts,
    events: MemoryEventSink,
    /// The HTTP client with the answers of the provider of the sign-in.
    provider: FakeHttpClient,
    key_value: KeyValueLog,
    auth: pqauth::Auth,
    service: AuthService,
    user: UserId,
    /// The cookies of the browser.
    jar: RefCell<BTreeMap<String, String>>,
    /// The value of each path parameter, with the path of its route.
    values: BTreeMap<&'static str, String>,
    /// An access token of the OAuth provider for userinfo.
    access_token: String,
    /// A key of the user.
    api_key: String,
    client: String,
}

impl World {
    fn new() -> Self {
        let mut world = Self::empty();
        world.sign_in();
        let post = |path: &str, body: Value| world.post(path, &body);
        let text = |value: &Value| value.as_str().expect("an identifier").to_owned();

        let organization = json!({"name": "Example", "slug": "example"});
        let org = text(&post("/v1/organizations", organization)["id"]);
        let body = json!({"email": "new@example.com", "roles": ["member"]});
        let invitation = text(&post(&format!("/v1/organizations/{org}/invitations"), body)["id"]);
        let body = json!({"name": "User", "scopes": ["project:read"], "rate_limit": 100});
        let user_key = post("/v1/api-keys", body);
        let body = json!({"name": "Organization", "scopes": ["member:read"]});
        let org_key = post(&format!("/v1/principals/{org}/api-keys"), body);

        // RFC 9728: the two resources are on the host of pqauth.
        let resources = "/v1/admin/oauth/resources";
        let body = json!({"identifier": fixtures::BASE_URL, "name": "Host"});
        post(resources, body);
        let body = json!({"identifier": format!("{}/api", fixtures::BASE_URL), "name": "API"});
        let resource = text(&post(resources, body)["id"]);
        let body = json!({
            "name": "Native",
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code"],
            "redirect_uris": [CALLBACK],
            "scopes": ["openid"],
        });
        let client = text(&post("/v1/oauth/clients", body)["client"]["client_id"]);

        // The consent, the grant and the access token come from a full authorization.
        let request = world.start(&authorize(&client));
        let path = format!("/v1/oauth/requests/{request}");
        assert_eq!(
            post(&format!("{path}/continue"), json!({}))["status"],
            "consent_required"
        );
        let answer = post(&format!("{path}/decision"), json!({"approve": true}));
        let code = query(answer["redirect_to"].as_str().unwrap(), "code");
        let form = format!(
            "grant_type=authorization_code&code={code}&code_verifier={VERIFIER}\
             &redirect_uri={CALLBACK}&client_id={client}"
        );
        let request = Request::post("/oauth2/token")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded");
        let tokens = world.send(request, form.into_bytes());
        assert_eq!(tokens.status(), 200);
        let tokens: Value = serde_json::from_slice(tokens.body().bytes()).unwrap();
        let request = world.start(&authorize(&client));
        let logout = world.start(&format!("{END_SESSION}?client_id={client}"));

        let values = BTreeMap::from([
            ("/v1/admin/users/{id}", world.user.to_string()),
            ("/v1/admin/users/{id}/sessions", world.user.to_string()),
            ("/v1/admin/oauth/resources/{id}", resource),
            ("/v1/api-keys/{id}", text(&user_key["api_key"]["id"])),
            ("/v1/principals/{id}/api-keys", org.clone()),
            (
                "/v1/principals/{id}/api-keys/{key}",
                format!("{org} {}", text(&org_key["api_key"]["id"])),
            ),
            ("/v1/oauth/clients/{id}", client.clone()),
            ("/v1/oauth/requests/{id}", request),
            ("/v1/oauth/logout-requests/{id}", logout),
            ("/v1/organizations/{org}", org.clone()),
            ("/v1/organizations/{org}/invitations", org.clone()),
            (
                "/v1/organizations/{org}/invitations/{id}",
                format!("{org} {invitation}"),
            ),
            ("/v1/organizations/{org}/members", org.clone()),
            ("/v1/organizations/{org}/members/count", org.clone()),
            (
                "/v1/organizations/{org}/members/{user}",
                format!("{org} {}", world.user),
            ),
            (PROVIDER_CALLBACK, String::from("github")),
            (
                "/.well-known/oauth-authorization-server/{*issuer}",
                String::from("auth"),
            ),
            (
                "/.well-known/oauth-protected-resource/{*resource}",
                String::from("api"),
            ),
        ]);
        let access_token = text(&tokens["access_token"]);
        let api_key = text(&user_key["secret"]);
        while world.ports.spawner.run_until_idle() > 0 {}
        world.values = values;
        world.access_token = access_token;
        world.api_key = api_key;
        world.client = client;
        world
    }

    /// The application with no row.
    fn empty() -> Self {
        Self::with_second_factor(true)
    }

    /// The application with no row. `second_factor` makes the email code a second factor.
    fn with_second_factor(second_factor: bool) -> Self {
        let ports = TestPorts::new();
        let events = MemoryEventSink::new();
        let provider = github();
        let key_value = KeyValueLog {
            store: Arc::new(MemoryKeyValue::new(Arc::new(ports.clock.clone()))),
            writes: Arc::default(),
        };
        let scopes: PermissionSet = ["project:read".parse().unwrap()].into_iter().collect();
        let mut passwordless = PasswordlessConfig::default();
        passwordless.second_factor = second_factor;
        let mut tokens = TokensConfig::new([]);
        tokens.mount = String::from("/auth");
        let secret = Secret::new(String::from("client-secret"));
        let many = Limit::new(1_000, Duration::from_mins(1));
        let auth = pqauth::Auth::builder()
            .base_url(fixtures::BASE_URL)
            .unwrap()
            .store(ports.store.clone())
            .keyring(fixtures::keyring())
            .runtime(ports.runtime())
            .entropy(ports.entropy())
            .mailer(ports.outbox.clone())
            .http_client(provider.clone())
            .key_value(key_value.clone())
            .event_sink(events.clone())
            .rate_limits(RateLimits {
                default: many,
                send: many,
                token: many,
                ..RateLimits::default()
            })
            .no_breach_check()
            .capabilities_document()
            .credentials(CredentialsConfig::default())
            .passwordless(passwordless)
            .two_factor(TwoFactorConfig::default())
            .oauth_client(OAuthClientConfig::new([ProviderConfig::new(
                GITHUB, "client", secret,
            )]))
            .tokens(tokens)
            .api_keys(ApiKeysConfig::with_fixed_permissions(scopes))
            .organizations(OrganizationsConfig::default())
            .admin(AdminConfig::default())
            .oauth_provider(OAuthProviderConfig::new("/authorize"))
            .passkeys(PasskeysConfig::new("Example"))
            .build()
            .unwrap();
        let service = AuthService::builder(auth.clone())
            .client_address(ClientAddressSource::Socket)
            .build()
            .unwrap();
        Self {
            ports,
            events,
            provider,
            key_value,
            auth,
            service,
            user: fixtures::user_id(1),
            jar: RefCell::default(),
            values: BTreeMap::new(),
            access_token: String::new(),
            api_key: String::new(),
            client: String::new(),
        }
    }

    fn at(&self, seconds: i64) -> Timestamp {
        let micros = i64::try_from(self.ports.clock.now().as_micros()).unwrap();
        Timestamp::from_unix_micros(micros + seconds * 1_000_000).unwrap()
    }

    /// Writes the administrator and a session with two factors, and puts the session in the jar.
    fn sign_in(&self) {
        let store = &self.ports.store;
        let user = User {
            id: self.user,
            email: Some(Email::new("user1@example.com")),
            email_verified_at: Some(self.at(0)),
            name: None,
        };
        let created = now_or_never(store.create_user(&user, self.at(0)));
        created.unwrap().unwrap();
        let target = Target {
            user: self.user,
            roles: &[],
            authority: None,
            seen: None,
        };
        let roles = [String::from("admin")];
        let written = now_or_never(store.set_global_roles(target, &roles, self.at(0)));
        assert_eq!(written.unwrap(), Ok(Written::Done(())));
        let secret = token::generate(TokenKind::Session, &FakeEntropy::with_seed(9)).unwrap();
        let method = |method| MethodRecord {
            method,
            strength: Strength::Symmetric,
            at: self.at(0),
        };
        let rows = SessionRows {
            token_digest: token::digest(&secret),
            methods: vec![method(AuthMethod::Password), method(AuthMethod::Totp)],
            session: Session {
                id: SessionId::new(self.at(0), [1; 10]).unwrap(),
                user_id: self.user,
                created_at: self.at(0),
                last_seen_at: self.at(0),
                idle_expires_at: self.at(7 * 86_400),
                absolute_expires_at: self.at(30 * 86_400),
                authenticated_at: self.at(0),
                assurance: 2,
                fresh_assurance: 2,
                classical: false,
                persistent: true,
                ip: None,
                user_agent: None,
            },
        };
        let created = now_or_never(store.create_session(&rows));
        created.unwrap().unwrap();
        let token = secret.expose_secret().to_owned();
        self.jar.borrow_mut().insert(SESSION_COOKIE.into(), token);
    }

    /// Sends a request, and waits for its tasks. The cookies are only those of the request.
    fn send(&self, request: http::request::Builder, body: Vec<u8>) -> Response<Buffered> {
        let address = PeerAddress(ADDRESS.parse().unwrap());
        let request = request.extension(address).body(Buffered::from(body));
        let response = now_or_never(self.service.handle(request.unwrap()));
        while self.ports.spawner.run_until_idle() > 0 {}
        response.expect("the request waits for nothing")
    }

    /// Adds the cookies of the jar to a request of a page of the application.
    fn signed_in(&self, request: http::request::Builder) -> http::request::Builder {
        let jar = self.jar.borrow();
        let cookies: Vec<String> = jar.iter().map(|(k, v)| format!("{k}={v}")).collect();
        request
            .header(COOKIE, cookies.join("; "))
            .header(ORIGIN, fixtures::BASE_URL)
            .header("sec-fetch-site", "same-origin")
    }

    fn post(&self, path: &str, body: &Value) -> Value {
        let request = Request::post(path).header(CONTENT_TYPE, "application/json");
        let response = self.send(self.signed_in(request), body.to_string().into_bytes());
        let status = response.status();
        let text = String::from_utf8_lossy(response.body().bytes());
        assert!(status.is_success(), "{path} {status} {text}");
        serde_json::from_str(&text).unwrap()
    }

    /// Starts a request at an endpoint of the provider, keeps its cookie, and gives its identifier.
    fn start(&self, path: &str) -> String {
        let response = self.send(self.signed_in(Request::get(path)), Vec::new());
        self.jar.borrow_mut().extend(cookies(&response));
        let location = response.headers()[LOCATION].to_str().unwrap();
        query(location, "request_id").to_owned()
    }

    /// Gives each `GET` route of the route table.
    fn routes(&self) -> Vec<&'static str> {
        let kernel = self.auth.kernel_routes().map(|r| (r.method, r.path));
        let features = self.auth.routes().map(|r| (r.method, r.path));
        let routes = kernel.chain(features);
        let get = |(method, _): &(pqauth::route::Method, _)| *method == pqauth::route::Method::Get;
        routes.filter(get).map(|(_, path)| path).collect()
    }

    /// Gives the path of a correct request for the route `route`.
    fn path(&self, route: &str) -> String {
        let mut path = match route {
            AUTHORIZE => authorize(&self.client),
            END_SESSION => format!("{END_SESSION}?client_id={}", self.client),
            _ => route.to_owned(),
        };
        let Some(values) = self.values.get(route) else {
            assert!(!route.contains('{'), "no sample request for GET {route}");
            return path;
        };
        for value in values.split(' ') {
            let (start, rest) = path.split_once('{').unwrap();
            path = format!("{start}{value}{}", rest.split_once('}').unwrap().1);
        }
        path
    }

    /// Sends a request with no body, and examines its writes in the key-value store.
    ///
    /// `counters` has each write that ARC-7 or the record of the route permits for this request,
    /// in the sequence of the writes. Thus a counter of a different user, a second increment of
    /// the same counter and a different write make the test fail.
    fn observe(&self, request: http::request::Builder, counters: &[String]) -> Observed {
        let before = self.state();
        self.key_value.writes.lock().unwrap().clear();
        let response = self.send(request, Vec::new());
        let writes = self.key_value.writes.lock().unwrap().clone();
        assert_eq!(writes, counters, "the writes in the key-value store");
        let after = self.state();
        Observed {
            response,
            before,
            after,
        }
    }

    /// Reads the full state. A message, an event and a request never change after the write.
    /// Thus the count of them is sufficient.
    fn state(&self) -> State {
        State {
            store: self.ports.store.snapshot(),
            others: BTreeMap::from([
                ("the outbox", self.ports.outbox.messages().len()),
                ("the events", self.events.events().len()),
                ("the provider", self.provider.requests().len()),
            ]),
        }
    }
}

/// The answers of the provider of the sign-in for one person with a verified address.
fn github() -> FakeHttpClient {
    let api = "https://api.github.com/user";
    let token = "https://github.com/login/oauth/access_token";
    let answer = |body: &Value| OutboundResponse {
        status: 200,
        headers: Vec::new(),
        body: body.to_string().into_bytes(),
    };
    let tokens = json!({"access_token": "access", "token_type": "bearer"});
    let emails = json!([{"email": "person@example.com", "primary": true, "verified": true}]);
    FakeHttpClient::new()
        .answer(OutboundMethod::Post, token, answer(&tokens))
        .answer(
            OutboundMethod::Get,
            api,
            answer(&json!({"id": 7, "login": "person"})),
        )
        .answer(
            OutboundMethod::Get,
            format!("{api}/emails"),
            answer(&emails),
        )
}

/// The counter of the client address in the class `class` (ARC-7), with one increment.
fn address_counter(class: &str) -> String {
    format!("increment pqauth:rate:{class}:{ADDRESS}")
}

/// Gives the writes in the key-value store that the records permit for a `GET` of `route`, when
/// the caller has no API key with a limit.
fn counters(route: &str) -> Vec<String> {
    match route {
        // API-9: the liveness route uses no counter.
        "/v1/health" => Vec::new(),
        // ARC-7: the class `token` of a route that a browser opens for a protocol.
        _ if EXCEPTIONS.contains(&route) => vec![address_counter("token")],
        _ => vec![address_counter("default")],
    }
}

/// Gives the cookies that a response sets.
fn cookies(response: &Response<Buffered>) -> Vec<(String, String)> {
    let cookies = response.headers().get_all(SET_COOKIE).iter();
    let cookies = cookies.map(|cookie| {
        let pair = cookie.to_str().unwrap().split(';').next().unwrap();
        let (name, value) = pair.split_once('=').unwrap();
        (name.to_owned(), value.to_owned())
    });
    cookies.collect()
}

/// A correct request at the authorization endpoint.
fn authorize(client: &str) -> String {
    format!(
        "{AUTHORIZE}?client_id={client}&redirect_uri={CALLBACK}&response_type=code&scope=openid\
         &code_challenge={CHALLENGE}&code_challenge_method=S256"
    )
}

/// Gives a parameter of the query of `url`.
fn query<'a>(url: &'a str, name: &str) -> &'a str {
    let pairs = url.split_once('?').unwrap().1.split('&');
    let mut pairs = pairs.filter_map(|pair| pair.split_once('='));
    let found = pairs.find(|(other, _)| *other == name);
    found.unwrap_or_else(|| panic!("no {name} in {url}")).1
}

#[test]
fn api_6_the_test_has_each_get_route_of_the_openapi_document() {
    let world = World::empty();
    let document: Value = serde_json::from_str(include_str!("../../../openapi.json")).unwrap();
    let paths = document["paths"].as_object().unwrap().iter();
    let expected = paths.filter(|(_, item)| item.get("get").is_some());
    let expected: BTreeSet<&String> = expected.map(|(path, _)| path).collect();
    assert!(expected.contains(&AUTHORIZE.to_owned()));
    // The document has no mark for a parameter that can have more than one segment.
    let routes = world.routes().into_iter();
    let routes: BTreeSet<String> = routes.map(|path| path.replace("{*", "{")).collect();
    assert_eq!(routes.iter().collect::<BTreeSet<_>>(), expected);
}

/// Sends the request, and makes sure that it changes nothing. Gives the status.
fn status_with_no_change(
    world: &World,
    request: http::request::Builder,
    path: &str,
    counters: &[String],
) -> u16 {
    let observed = world.observe(request, counters);
    assert_eq!(observed.changed(), [""; 0], "{path}");
    observed.response.status().as_u16()
}

#[test]
fn api_6_no_get_route_changes_the_store() {
    let world = World::new();
    for route in world.routes() {
        let path = world.path(route);
        if !EXCEPTIONS.contains(&route) {
            let mut request = world.signed_in(Request::get(&path));
            if route == "/oauth2/userinfo" {
                let token = format!("Bearer {}", world.access_token);
                request = Request::get(&path).header(AUTHORIZATION, token);
            }
            let status = status_with_no_change(&world, request, &path, &counters(route));
            assert_eq!(status, 200, "{path}");
            let status =
                status_with_no_change(&world, Request::get(&path), &path, &counters(route));
            assert!(matches!(status, 200 | 401 | 404), "{path} {status}");
        }
        // API-3: the server does not answer HEAD. No route has this method, thus no class of
        // ARC-7 applies.
        let request = world.signed_in(Request::head(&path));
        let status = status_with_no_change(&world, request, &path, &[]);
        assert_eq!(status, 405, "{path}");
    }
}

/// A server with only one user has no signing key and no other row. A `GET` must not create one.
#[test]
fn api_6_no_get_route_creates_a_row_that_is_missing() {
    let world = World::empty();
    world.sign_in();
    for route in world.routes() {
        if !EXCEPTIONS.contains(&route) && !route.contains('{') {
            let request = world.signed_in(Request::get(route));
            let status = status_with_no_change(&world, request, route, &counters(route));
            assert!(matches!(status, 200 | 401 | 404), "{route} {status}");
        }
    }
}

/// The two endpoints of the provider only store a request in the challenge store: one new
/// challenge and its row. Each earlier row stays the same.
#[test]
fn api_6_the_endpoints_of_the_provider_change_no_session_and_no_account() {
    let world = World::new();
    let client: OAuthClientId = world.client.parse().unwrap();
    let store = &world.ports.store;
    for (route, table) in [
        (AUTHORIZE, "oauth_requests"),
        (END_SESSION, "oauth_logouts"),
    ] {
        for signed_in in [true, false] {
            // Thus the time of the new challenge is different from the time of each earlier one.
            world.ports.clock.advance(Duration::from_secs(1));
            let mut request = Request::get(world.path(route));
            if signed_in {
                request = world.signed_in(request);
            }
            let observed = world.observe(request, &counters(route));
            assert_eq!(observed.changed(), ["challenges", table]);
            assert_eq!(observed.added("challenges"), Some(1), "{route}");
            assert_eq!(observed.added(table), Some(1), "{route}");

            // The new row belongs to the new challenge, and the answer has their identifier.
            let id: ChallengeId = query(observed.location(), "request_id").parse().unwrap();
            let challenge = if route == AUTHORIZE {
                let found = now_or_never(store.find_authorization_request(id)).unwrap();
                let (challenge, request) = found.unwrap().expect("the new request");
                assert_eq!(request.client_id, client);
                assert_eq!(request.redirect_uri, CALLBACK);
                assert_eq!(request.code_challenge, pkce_s256(VERIFIER));
                assert_eq!(
                    challenge.purpose,
                    ChallengePurpose::OAuthAuthorizationRequest
                );
                challenge
            } else {
                let found = now_or_never(store.find_logout_request(id)).unwrap();
                let (challenge, request) = found.unwrap().expect("the new request");
                assert_eq!(request.client_id, Some(client));
                assert_eq!(request.session_id, None);
                assert_eq!(challenge.purpose, ChallengePurpose::OAuthLogoutRequest);
                challenge
            };
            assert_eq!(challenge.id, id);
            assert_eq!(challenge.created_at, world.at(0), "{route}");
            assert_eq!((challenge.user_id, challenge.consumed_at), (None, None));
        }
    }
}

/// The state and PKCE protect the callback. Thus a link that a scanner fetches has no effect.
#[test]
fn api_6_the_oauth_callback_with_no_flow_of_the_browser_changes_nothing() {
    let world = World::new();
    let path = world.path(PROVIDER_CALLBACK);
    let path = format!("{path}?code=code&state={CHALLENGE}");
    for request in [world.signed_in(Request::get(&path)), Request::get(&path)] {
        let observed = world.observe(request, &counters(PROVIDER_CALLBACK));
        assert_ne!(query(observed.location(), "error"), "");
        assert_eq!(observed.changed(), [""; 0]);
    }
}

/// A different browser with the correct state has no effect, and the flow stays open. Thus a
/// link scanner cannot stop the sign-in of the user.
#[test]
fn api_6_the_oauth_callback_from_a_different_browser_keeps_the_flow_open() {
    // With no second factor, the callback completes the sign-in.
    let world = World::with_second_factor(false);
    world.sign_in();
    let start = |request: http::request::Builder| {
        let body = json!({"redirect_to": "/after", "error_redirect_to": "/failed"});
        let request = request.header(CONTENT_TYPE, "application/json");
        let started = world.send(request, body.to_string().into_bytes());
        assert_eq!(started.status(), 200);
        let output: Value = serde_json::from_slice(started.body().bytes()).unwrap();
        let url = output["authorization_url"].as_str().unwrap();
        let cookies = cookies(&started);
        assert_eq!(cookies.len(), 1);
        (query(url, "state").to_owned(), cookies)
    };
    let route = "/v1/sign-in/oauth/github";
    // The browser of the user has no session and no other cookie.
    let request = Request::post(route)
        .header(ORIGIN, fixtures::BASE_URL)
        .header("sec-fetch-site", "same-origin");
    let (state, flow) = start(request);
    // A different browser has a session and the cookie of its own flow.
    let (_, other) = start(world.signed_in(Request::post(route)));
    world.jar.borrow_mut().extend(other);

    let path = format!("/v1/oauth/callback/github?code=code&state={state}");
    let counters = counters(PROVIDER_CALLBACK);
    for request in [world.signed_in(Request::get(&path)), Request::get(&path)] {
        let observed = world.observe(request, &counters);
        assert_eq!(observed.changed(), [""; 0]);
        assert_eq!(query(observed.location(), "error"), "wrong_browser");
        assert_eq!(cookies(&observed.response), []);
    }

    let (name, value) = &flow[0];
    let request = Request::get(&path).header(COOKIE, format!("{name}={value}"));
    let observed = world.observe(request, &counters);
    assert_eq!(observed.location(), format!("{}/after", fixtures::BASE_URL));
    assert!(
        cookies(&observed.response)
            .iter()
            .any(|(name, value)| name == SESSION_COOKIE && !value.is_empty())
    );
    for table in ["users", "identities", "sessions"] {
        assert_eq!(observed.added(table), Some(1), "{table}");
    }
    // The code exchange, the profile and the addresses.
    let requests = |state: &State| state.others["the provider"];
    assert_eq!(
        (requests(&observed.before), requests(&observed.after)),
        (0, 3)
    );
}

/// The exception of SES-2: each use extends the session, one time in each touch interval.
#[test]
fn api_6_ses_2_a_get_changes_only_the_two_times_of_the_use_of_a_session() {
    let world = World::new();
    let session = || {
        let sessions = world.ports.store.list_sessions(world.user, world.at(0));
        let mut sessions = now_or_never(sessions).unwrap().unwrap();
        assert_eq!(sessions.len(), 1);
        sessions.remove(0)
    };
    let get = || {
        let request = world.signed_in(Request::get("/v1/session"));
        let observed = world.observe(request, &counters("/v1/session"));
        assert_eq!(observed.response.status(), 200);
        observed.changed()
    };
    world.ports.clock.advance(Duration::from_mins(6));
    let mut expected = session();
    assert_eq!(get(), ["sessions"]);
    expected.0.last_seen_at = world.at(0);
    expected.0.idle_expires_at = world.at(7 * 86_400);
    assert_eq!(session(), expected);
    world.ports.clock.advance(Duration::from_mins(4));
    assert_eq!(get(), [""; 0]);
}

/// The exception of AKY-1: the server updates `last_used_at` one time in each minute at maximum.
#[test]
fn api_6_aky_1_a_get_changes_only_the_last_use_of_an_api_key() {
    let world = World::new();
    let id = &world.values["/v1/api-keys/{id}"];
    let org_key = &world.values["/v1/principals/{id}/api-keys/{key}"];
    let (org, org_key) = org_key.split_once(' ').unwrap();
    // The store has a key of a different owner. Thus the test sees a change of that key.
    let find = |owner, id: &str| {
        let key = world.ports.store.find_api_key(owner, id.parse().unwrap());
        now_or_never(key).unwrap().unwrap().expect("a stored key")
    };
    let org: OrganizationId = org.parse().unwrap();
    assert_eq!(find(org.into(), org_key).last_used_at, None);
    // The key has a limit, thus the server counts the request also for the key (AKY-1).
    let counters = [
        address_counter("default"),
        format!("increment pqauth:api-key:{id}"),
    ];
    let get = || {
        let key = format!("Bearer {}", world.api_key);
        let request = Request::get("/v1/identity").header(AUTHORIZATION, key);
        let observed = world.observe(request, &counters);
        assert_eq!(observed.response.status(), 200);
        observed
    };
    let row = format!("{:?}", find(world.user.into(), id).id);
    let last_use = |at: Option<Timestamp>| format!("last_used_at: {at:?}");
    // The first use, and a use after one minute. The comparison has each value of each key.
    let mut earlier = None;
    for wait in [0, 60] {
        world.ports.clock.advance(Duration::from_secs(wait));
        let observed = get();
        assert_eq!(observed.changed(), ["api_keys"]);
        let now = Some(world.at(0));
        let before = &observed.before.store["api_keys"];
        let expected = before.with_one_change(&row, &last_use(earlier), &last_use(now));
        assert_eq!(
            observed.after.store["api_keys"], expected,
            "a value that is not the last use of the key changed"
        );
        earlier = now;
    }
    world.ports.clock.advance(Duration::from_secs(59));
    assert_eq!(get().changed(), [""; 0]);
}
