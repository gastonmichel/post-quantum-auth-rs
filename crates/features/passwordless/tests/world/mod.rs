//! The test world of the passwordless feature: an `Auth` value with the fake ports, the
//! feature, the HTTP service, and a browser.
#![allow(dead_code, unreachable_pub)]

pub mod accounts;
pub mod held;
pub mod hooked;
pub mod mandatory;

use std::collections::BTreeMap;

use http::header::{CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE};
use http::{Method, Request, Response};
use pqauth_codec::cookie::SetCookie;
use pqauth_codec::origin::TrustedOrigins;
use pqauth_core::Auth;
use pqauth_core::mail::{OutboundEmail, SignInLink};
use pqauth_core::ports::Clock as _;
use pqauth_core::user::User;
use pqauth_http::{AuthService, Buffered, ClientAddressSource, PeerAddress};
use pqauth_passwordless::store::PasswordlessStore;
use pqauth_passwordless::{Passwordless, PasswordlessConfig};
use pqauth_testkit::{TestPorts, fixtures, now_or_never};
use pqauth_types::{Email, Timestamp, UserId};

/// The address of the test client.
pub const CLIENT: &str = "192.0.2.10";

/// The route that asks for a sign-in link.
pub const REQUEST: &str = "/v1/sign-in/email";

/// The route that completes an email sign-in.
pub const COMPLETE: &str = "/v1/sign-in/email/complete";

pub type Builder = pqauth_core::AuthBuilder<
    pqauth_core::BaseUrl,
    pqauth_core::WithStore<pqauth_testkit::MemoryStore>,
>;

pub struct World {
    pub ports: TestPorts,
    pub auth: Auth,
    pub service: AuthService,
}

impl World {
    /// A world with the default configuration.
    pub fn new() -> Self {
        Self::with(|config| config, |builder| builder)
    }

    pub fn with(
        configure: impl FnOnce(PasswordlessConfig) -> PasswordlessConfig,
        auth: impl FnOnce(Builder) -> Builder,
    ) -> Self {
        Self::with_store(configure, auth, |ports| ports.store.clone())
    }

    /// A world whose feature uses the store that `store` makes from the fake ports.
    pub fn with_store<S: PasswordlessStore + 'static>(
        configure: impl FnOnce(PasswordlessConfig) -> PasswordlessConfig,
        auth: impl FnOnce(Builder) -> Builder,
        store: impl FnOnce(&TestPorts) -> S,
    ) -> Self {
        Self::on_ports(TestPorts::new(), configure, auth, store)
    }

    /// A world on the fake ports `ports`. Two worlds on the same ports share the store
    /// and the clock, as two configurations of one deployment do.
    pub fn on_ports<S: PasswordlessStore + 'static>(
        ports: TestPorts,
        configure: impl FnOnce(PasswordlessConfig) -> PasswordlessConfig,
        auth: impl FnOnce(Builder) -> Builder,
        store: impl FnOnce(&TestPorts) -> S,
    ) -> Self {
        let feature = Passwordless::new(configure(PasswordlessConfig::default()), store(&ports));
        let auth = auth(pqauth_testkit::builder(&ports).unwrap().feature(feature))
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
    pub fn user(&self, n: u8) -> UserId {
        let id = fixtures::user_id(n);
        self.ports.store.insert_user(User {
            id,
            email: Some(Email::new(format!("user{n}@example.com"))),
            email_verified_at: Some(self.now()),
            name: Some(format!("User {n}")),
        });
        id
    }

    /// Writes the user `n` as [`World::user`] does, with an address that is not verified.
    pub fn unverified_user(&self, n: u8) -> UserId {
        let id = fixtures::user_id(n);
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

    /// Runs the spawned tasks, and gives the messages of the outbox.
    pub fn messages(&self) -> Vec<OutboundEmail> {
        while self.ports.spawner.run_until_idle() > 0 {}
        self.ports.outbox.messages()
    }

    /// Gives the last `SignInLink` message.
    pub fn last_link(&self) -> SignInLink {
        let messages = self.messages();
        let Some(OutboundEmail::SignInLink(message)) = messages.last() else {
            panic!("the outbox has no SignInLink message: {messages:?}");
        };
        message.clone()
    }

    /// Gives the token of the last `SignInLink` message.
    pub fn link_token(&self) -> String {
        let message = self.last_link();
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

    /// Makes a POST request with a JSON body.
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

    /// Asks for a sign-in link for `email`.
    pub fn ask(&mut self, world: &World, email: &str) -> Response<Buffered> {
        let body = serde_json::json!({ "email": email }).to_string();
        self.post(world, REQUEST, &body)
    }

    /// Completes the sign-in with the link token `token`.
    pub fn open_link(&mut self, world: &World, token: &str) -> Response<Buffered> {
        let body = serde_json::json!({ "token": token }).to_string();
        self.post(world, COMPLETE, &body)
    }

    /// Completes the sign-in of the challenge `challenge` with the code `code`.
    pub fn type_code(&mut self, world: &World, challenge: &str, code: &str) -> Response<Buffered> {
        let body = serde_json::json!({ "challenge_id": challenge, "code": code }).to_string();
        self.post(world, COMPLETE, &body)
    }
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

/// Gives the error codes that the description of the route `path` declares (API-10).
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

/// Makes sure that the route `path` declares each problem of `problems` (API-10).
pub fn assert_declared(world: &World, path: &str, problems: &[(u16, String)]) {
    let declared = declared(world, path);
    for (status, code) in problems {
        assert!(
            declared.contains(&code.as_str()),
            "{path} gives {status} {code}, but its description does not declare it"
        );
    }
}
