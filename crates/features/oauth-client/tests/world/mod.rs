//! The test world of the feature: an `Auth` value with the fake ports, the provider of the
//! tests, the HTTP service, and a browser with the cookie rules of `SameSite`.
#![allow(dead_code, unreachable_pub, unused_imports)]

pub mod double;
pub mod idp;
pub mod oidc;

use core::pin::pin;
use core::task::{Context, Poll, Waker};
use std::collections::BTreeMap;

use http::header::{CONTENT_TYPE, COOKIE, LOCATION, ORIGIN, SET_COOKIE};
use http::{Method, Request, Response};
use pqauth_codec::cookie::{SameSite, SetCookie};
use pqauth_codec::form::Form;
use pqauth_codec::origin::TrustedOrigins;
use pqauth_core::Auth;
use pqauth_core::events::AuditEvent;
use pqauth_core::ports::Clock as _;
use pqauth_core::session::{
    AuthMethod, MethodRecord, SESSION_COOKIE, Session, SessionRows, SessionStore as _, Strength,
};
use pqauth_core::user::User;
use pqauth_crypto::token::{self, TokenKind};
use pqauth_http::{AuthService, Buffered, ClientAddressSource, PeerAddress};
use pqauth_oauth_client::store::{Identity, OAuthClientStore as _};
use pqauth_oauth_client::{
    DISCORD, GITHUB, OAuthClient, OAuthClientConfig, ProviderConfig, ProviderDefinition,
    ResponseMode,
};
use pqauth_testkit::{FakeEntropy, MemoryEventSink, TestPorts, fixtures};
use pqauth_types::{Email, Secret, SessionId, Timestamp, UserId};
use serde_json::{Value, json};

pub use double::Double;
pub use idp::{Idp, answer};

/// The address of the test client.
pub const CLIENT: &str = "192.0.2.10";

pub const GITHUB_TOKEN: &str = "https://github.com/login/oauth/access_token";
pub const GITHUB_USER: &str = "https://api.github.com/user";
pub const GITHUB_EMAILS: &str = "https://api.github.com/user/emails";
pub const DISCORD_TOKEN: &str = "https://discord.com/api/oauth2/token";
pub const DISCORD_USER: &str = "https://discord.com/api/users/@me";

pub type Builder = pqauth_core::AuthBuilder<
    pqauth_core::BaseUrl,
    pqauth_core::WithStore<pqauth_testkit::MemoryStore>,
>;

pub struct World {
    pub ports: TestPorts,
    pub idp: Idp,
    pub double: Double,
    pub events: MemoryEventSink,
    pub auth: Auth,
    pub service: AuthService,
}

/// A generic provider with the standard profile at `https://{id}.example`.
pub fn generic(id: &'static str) -> ProviderDefinition {
    let mut definition = ProviderDefinition::new(
        id,
        id,
        format!("https://{id}.example/authorize"),
        format!("https://{id}.example/token"),
        format!("https://{id}.example/me"),
    );
    definition.default_scopes = &["profile", "email"];
    definition
}

pub fn secret(text: &str) -> Secret<String> {
    Secret::new(String::from(text))
}

/// The providers of the default world: GitHub, Discord, `issuer` with an issuer, and `forms`
/// with `form_post`.
pub fn config() -> OAuthClientConfig {
    let mut issuer = generic("issuer");
    issuer.issuer = Some("https://issuer.example".into());
    let mut forms = generic("forms");
    forms.response_mode = ResponseMode::FormPost;
    OAuthClientConfig::new([
        ProviderConfig::new(GITHUB, "github-client", secret("github-secret")),
        ProviderConfig::new(DISCORD, "discord client", secret("discord+secret/ü")),
        ProviderConfig::public(issuer, "issuer-client"),
        ProviderConfig::new(forms, "forms-client", secret("forms-secret")),
    ])
}

/// Gives the configuration of the provider `id` of `config`.
pub fn provider<'a>(config: &'a mut OAuthClientConfig, id: &str) -> &'a mut ProviderConfig {
    config
        .providers
        .iter_mut()
        .find(|provider| provider.definition.id == id)
        .unwrap()
}

impl World {
    pub fn new() -> Self {
        Self::with(|_| {}, |builder, _| builder)
    }

    pub fn configured(configure: impl FnOnce(&mut OAuthClientConfig)) -> Self {
        Self::with(configure, |builder, _| builder)
    }

    pub fn with(
        configure: impl FnOnce(&mut OAuthClientConfig),
        auth: impl FnOnce(Builder, &TestPorts) -> Builder,
    ) -> Self {
        Self::on_ports(TestPorts::new(), configure, auth)
    }

    /// A world on the fake ports `ports`. Two worlds on the same ports share the store and
    /// the clock, as two configurations of one deployment do.
    pub fn on_ports(
        ports: TestPorts,
        configure: impl FnOnce(&mut OAuthClientConfig),
        auth: impl FnOnce(Builder, &TestPorts) -> Builder,
    ) -> Self {
        let (idp, events) = (Idp::default(), MemoryEventSink::new());
        let double = Double::new(ports.store.clone());
        let mut config = config();
        configure(&mut config);
        let feature = OAuthClient::new(config, double.clone());
        let builder = pqauth_testkit::builder(&ports)
            .unwrap()
            .http_client(idp.clone())
            // Two worlds on one store must not make the same identifiers.
            .entropy(FakeEntropy::with_seed(
                500 + ports.store.challenges().len() as u64,
            ))
            .event_sink(events.clone())
            .feature(feature);
        let auth = auth(builder, &ports).build().unwrap();
        let service = AuthService::builder(auth.clone())
            .client_address(ClientAddressSource::Socket)
            .bearer_transport(TrustedOrigins::default())
            .build()
            .unwrap();
        let world = Self {
            ports,
            idp,
            double,
            events,
            auth,
            service,
        };
        world.github(583_231, &json!([]));
        world.idp.always(
            GITHUB_TOKEN,
            &json!({ "access_token": "gho_access", "token_type": "bearer", "scope": "read:user,user:email" }),
        );
        world
    }

    /// Gives the profile `id` of GitHub with the addresses `emails`.
    pub fn github(&self, id: u64, emails: &Value) {
        let user = json!({ "id": id, "login": "octocat", "name": "The Octocat", "email": "public@example.com" });
        self.idp.always(GITHUB_USER, &user);
        self.idp.always(GITHUB_EMAILS, emails);
    }

    /// Gives the profile `id` of GitHub with one primary address.
    pub fn github_with(&self, id: u64, email: &str, verified: bool) {
        let emails = json!([{ "email": email, "primary": true, "verified": verified }]);
        self.github(id, &emails);
    }

    /// Gives the answers of the generic provider `id`.
    pub fn generic_with(&self, id: &str, subject: &str, email: &str, verified: &Value) {
        let token = json!({ "access_token": "generic-access", "token_type": "Bearer" });
        self.idp
            .always(&format!("https://{id}.example/token"), &token);
        let me = json!({ "sub": subject, "email": email, "email_verified": verified });
        self.idp.always(&format!("https://{id}.example/me"), &me);
    }

    /// Sends `request` from the peer address [`CLIENT`].
    pub fn send(&self, mut request: Request<Buffered>) -> Response<Buffered> {
        request
            .extensions_mut()
            .insert(PeerAddress(CLIENT.parse().unwrap()));
        run(self.service.handle(request))
    }

    /// Writes the user `n` with the address `user{n}@example.com`, and gives its identifier.
    pub fn user(&self, n: u8, verified: bool) -> UserId {
        let id = fixtures::user_id(n);
        self.ports.store.insert_user(User {
            id,
            email: Some(Email::new(format!("user{n}@example.com"))),
            email_verified_at: verified.then(|| self.now()),
            name: Some(format!("User {n}")),
        });
        id
    }

    /// Gives the time of the fake clock.
    pub fn now(&self) -> Timestamp {
        let micros = i64::try_from(self.ports.clock.now().as_micros()).unwrap();
        Timestamp::from_unix_micros(micros).unwrap()
    }

    /// Gives a browser with a fresh session of `user`. The session row `n` comes directly
    /// from the store.
    pub fn session_browser(&self, user: UserId, n: u8) -> Browser {
        let entropy = FakeEntropy::with_seed(1_000 + u64::from(n));
        let parsed = token::generate(TokenKind::Session, &entropy).unwrap();
        let now = self.now();
        let later = Timestamp::from_unix_micros(now.unix_micros() + 86_400_000_000).unwrap();
        let session = Session {
            id: session_id(now, n),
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
        run(self.ports.store.create_session(&rows)).unwrap();
        let mut browser = Browser::default();
        let cookie = (parsed.expose_secret().to_owned(), SameSite::Strict);
        browser.cookies.insert(String::from(SESSION_COOKIE), cookie);
        browser
    }

    /// Gives the identity of `subject` at `provider`.
    pub fn identity(&self, provider: &str, subject: &str) -> Option<Identity> {
        run(self.ports.store.find_identity(provider, subject)).unwrap()
    }

    /// Gives the identities of `user`.
    pub fn identities(&self, user: UserId) -> Vec<Identity> {
        let rows = run(self.ports.store.list_identities(user)).unwrap();
        rows.into_iter().map(|(row, _)| row).collect()
    }

    pub fn find_user(&self, email: &str) -> Option<User> {
        run(self.ports.store.find_user_by_email(&Email::new(email))).unwrap()
    }

    /// Gives the user of the session in `browser`.
    pub fn signed_in(&self, browser: &Browser) -> Option<UserId> {
        let response = self.send(browser.request(Method::GET, "/v1/session", ""));
        let id = json(&response)["user"]["id"].as_str()?.to_owned();
        Some(id.parse().unwrap())
    }

    pub fn event_list(&self) -> Vec<AuditEvent> {
        self.events.events()
    }
}

/// Gives the identifier of the session `n` of [`World::session_browser`].
pub fn session_id(now: Timestamp, n: u8) -> SessionId {
    SessionId::new(now, [n; 10]).unwrap()
}

/// Runs a future that waits only for the fake provider.
pub fn run<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..100 {
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return output;
        }
    }
    panic!("the future waits for an event that does not come");
}

/// A browser: it keeps the cookies with their `SameSite` value.
#[derive(Debug, Default, Clone)]
pub struct Browser {
    pub cookies: BTreeMap<String, (String, SameSite)>,
}

/// The data of an authorization URL.
pub struct Sent {
    pub url: String,
    pub endpoint: String,
    query: Form,
}

impl Sent {
    pub fn get(&self, name: &str) -> &str {
        self.query
            .get(name)
            .unwrap_or_else(|| panic!("no {name} in {}", self.url))
    }

    pub fn has(&self, name: &str) -> bool {
        self.query.get(name).is_some()
    }
}

impl Browser {
    pub fn cookie(&self, name: &str) -> Option<&str> {
        self.cookies.get(name).map(|(value, _)| value.as_str())
    }

    /// Makes a request with the cookies that `send` permits.
    fn build(
        &self,
        method: Method,
        path: &str,
        media_type: &str,
        body: &str,
        send: impl Fn(SameSite) -> bool,
    ) -> http::request::Builder {
        let _ = body;
        let mut request = Request::builder().method(method).uri(path);
        if !media_type.is_empty() {
            request = request.header(CONTENT_TYPE, media_type);
        }
        let jar: Vec<String> = self
            .cookies
            .iter()
            .filter(|(_, (_, same_site))| send(*same_site))
            .map(|(name, (value, _))| format!("{name}={value}"))
            .collect();
        if !jar.is_empty() {
            request = request.header(COOKIE, jar.join("; "));
        }
        request
    }

    /// Makes a same-origin request with a JSON body.
    pub fn request(&self, method: Method, path: &str, body: &str) -> Request<Buffered> {
        let media_type = if body.is_empty() {
            ""
        } else {
            "application/json"
        };
        self.build(method, path, media_type, body, |_| true)
            .header(ORIGIN, fixtures::BASE_URL)
            .header("sec-fetch-site", "same-origin")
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
                let value = (cookie.value, cookie.same_site.unwrap());
                self.cookies.insert(cookie.name, value);
            }
        }
    }

    /// Sends a same-origin request, and keeps the cookies of the response.
    pub fn call(
        &mut self,
        world: &World,
        method: Method,
        path: &str,
        body: &str,
    ) -> Response<Buffered> {
        let response = world.send(self.request(method, path, body));
        self.apply(&response);
        response
    }

    /// Starts a sign-in with `provider`.
    pub fn start(&mut self, world: &World, provider: &str) -> Sent {
        self.start_at(world, &format!("/v1/sign-in/oauth/{provider}"))
    }

    /// Starts a link of `provider` from the session of the browser.
    pub fn start_link(&mut self, world: &World, provider: &str) -> Sent {
        self.start_at(world, &format!("/v1/user/identities/{provider}/link"))
    }

    /// Starts a flow at the start route `path`.
    pub fn start_path(&mut self, world: &World, path: &str) -> Sent {
        self.start_at(world, path)
    }

    fn start_at(&mut self, world: &World, path: &str) -> Sent {
        let body = json!({ "redirect_to": "/welcome", "error_redirect_to": "/oops?tab=1#top" });
        let response = self.call(world, Method::POST, path, &body.to_string());
        assert_eq!(response.status().as_u16(), 200, "{:?}", json(&response));
        sent(&response)
    }

    /// Goes to `path` from a different site, as the redirect of a provider does. The browser
    /// sends only the `Lax` and `None` cookies.
    pub fn navigate(&mut self, world: &World, path: &str) -> Response<Buffered> {
        let request = self
            .build(Method::GET, path, "", "", |same_site| {
                same_site != SameSite::Strict
            })
            .header("sec-fetch-site", "cross-site")
            .body(Buffered::empty())
            .unwrap();
        let response = world.send(request);
        self.apply(&response);
        response
    }

    /// Sends the form of a `form_post` provider from `origin`. The browser sends only the
    /// `None` cookies.
    pub fn post_form(
        &mut self,
        world: &World,
        path: &str,
        origin: &str,
        form: &str,
    ) -> Response<Buffered> {
        let media_type = "application/x-www-form-urlencoded";
        let request = self
            .build(Method::POST, path, media_type, form, |same_site| {
                same_site == SameSite::None
            })
            .header(ORIGIN, origin)
            .header("sec-fetch-site", "cross-site")
            .body(Buffered::from(form.as_bytes().to_vec()))
            .unwrap();
        let response = world.send(request);
        self.apply(&response);
        response
    }

    /// Comes back from `provider` with the code `the-code` and the state `state`.
    pub fn come_back(&mut self, world: &World, provider: &str, state: &str) -> Response<Buffered> {
        let path = format!("/v1/oauth/callback/{provider}?code=the-code&state={state}");
        self.navigate(world, &path)
    }

    /// Does a complete sign-in with `provider`, and gives the target of the redirect.
    pub fn sign_in(&mut self, world: &World, provider: &str) -> String {
        let sent = self.start(world, provider);
        let state = sent.get("state").to_owned();
        location(&self.come_back(world, provider, &state))
    }
}

/// Reads the authorization URL of the response of a start route.
pub fn sent(response: &Response<Buffered>) -> Sent {
    let url = json(response)["authorization_url"]
        .as_str()
        .unwrap()
        .to_owned();
    let (endpoint, query) = url.split_once('?').unwrap();
    Sent {
        endpoint: endpoint.to_owned(),
        query: Form::parse(query.as_bytes()).unwrap(),
        url,
    }
}

/// Gives the target of a `303` response. The body of the response is empty.
pub fn location(response: &Response<Buffered>) -> String {
    assert_eq!(response.status().as_u16(), 303, "{:?}", response.body());
    assert_eq!(response.body().bytes(), b"");
    response.headers()[LOCATION].to_str().unwrap().to_owned()
}

/// The target of a failed flow of [`Browser::start`] with the error `code`.
pub fn oops(code: &str) -> String {
    format!("https://app.example/oops?tab=1&error={code}#top")
}

/// The default error page with the error `code`.
pub fn error_page(code: &str) -> String {
    format!("https://app.example/sign-in/error?error={code}")
}

pub const WELCOME: &str = "https://app.example/welcome";

pub fn json(response: &Response<Buffered>) -> Value {
    serde_json::from_slice(response.body().bytes()).unwrap_or(Value::Null)
}

/// Gives the status and the problem code of a problem response.
pub fn problem(response: &Response<Buffered>) -> (u16, String) {
    let code = json(response)["code"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    (response.status().as_u16(), code)
}
