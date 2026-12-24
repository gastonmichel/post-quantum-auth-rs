//! The test world of the two-factor feature: an `Auth` value with the fake ports, the
//! feature, the HTTP service, and a browser.
#![allow(dead_code, unreachable_pub)]

pub mod double;
pub mod passkey;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU8, Ordering};

use core::time::Duration;

use http::header::{CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE};
use http::{Method, Request, Response};
use pqauth_codec::cookie::SetCookie;
use pqauth_codec::origin::TrustedOrigins;
use pqauth_core::contracts::Authenticated;
use pqauth_core::limits::{Limit, RateLimits};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::ports::Clock as _;
use pqauth_core::session::{
    AuthMethod, MethodRecord, Session, SessionRows, SessionStore as _, Strength,
};
use pqauth_core::sign_in::{CHALLENGE_COOKIE, SignInOutcome, complete_sign_in};
use pqauth_core::user::User;
use pqauth_core::{Auth, Caller, Cx};
use pqauth_crypto::token::{self, TokenKind};
use pqauth_http::{AuthService, Buffered, ClientAddressSource, PeerAddress};
use pqauth_testkit::{FakeEntropy, TestPorts, fixtures, now_or_never};
use pqauth_two_factor::{TwoFactor, TwoFactorConfig, base32, totp};
use pqauth_types::{ChallengeId, Email, SessionId, Timestamp, UserId};

/// The address of the test client.
pub const CLIENT: &str = "192.0.2.10";

/// The name of the session cookie (SES-3).
pub const SESSION_COOKIE: &str = "__Host-pqauth.session";

pub struct World {
    pub ports: TestPorts,
    pub auth: Auth,
    pub service: AuthService,
    /// The number of the next session of [`World::enrolled`].
    next_session: AtomicU8,
}

impl World {
    /// A world with the default configuration.
    pub fn new() -> Self {
        Self::with(|builder| builder)
    }

    pub fn with(
        auth: impl FnOnce(
            pqauth_core::AuthBuilder<
                pqauth_core::BaseUrl,
                pqauth_core::WithStore<pqauth_testkit::MemoryStore>,
            >,
        ) -> pqauth_core::AuthBuilder<
            pqauth_core::BaseUrl,
            pqauth_core::WithStore<pqauth_testkit::MemoryStore>,
        >,
    ) -> Self {
        Self::with_store(|ports| ports.store.clone(), auth)
    }

    /// A world with the feature store that `store` gives, for example a double.
    pub fn with_store<S: pqauth_two_factor::store::TwoFactorStore + 'static>(
        store: impl FnOnce(&TestPorts) -> S,
        auth: impl FnOnce(
            pqauth_core::AuthBuilder<
                pqauth_core::BaseUrl,
                pqauth_core::WithStore<pqauth_testkit::MemoryStore>,
            >,
        ) -> pqauth_core::AuthBuilder<
            pqauth_core::BaseUrl,
            pqauth_core::WithStore<pqauth_testkit::MemoryStore>,
        >,
    ) -> Self {
        Self::build(TestPorts::new(), store, auth)
    }

    /// A world with the fake ports `ports`, for example the ports of an earlier world.
    pub fn with_ports(
        ports: TestPorts,
        auth: impl FnOnce(
            pqauth_core::AuthBuilder<
                pqauth_core::BaseUrl,
                pqauth_core::WithStore<pqauth_testkit::MemoryStore>,
            >,
        ) -> pqauth_core::AuthBuilder<
            pqauth_core::BaseUrl,
            pqauth_core::WithStore<pqauth_testkit::MemoryStore>,
        >,
    ) -> Self {
        Self::build(ports, |ports| ports.store.clone(), auth)
    }

    fn build<S: pqauth_two_factor::store::TwoFactorStore + 'static>(
        ports: TestPorts,
        store: impl FnOnce(&TestPorts) -> S,
        auth: impl FnOnce(
            pqauth_core::AuthBuilder<
                pqauth_core::BaseUrl,
                pqauth_core::WithStore<pqauth_testkit::MemoryStore>,
            >,
        ) -> pqauth_core::AuthBuilder<
            pqauth_core::BaseUrl,
            pqauth_core::WithStore<pqauth_testkit::MemoryStore>,
        >,
    ) -> Self {
        Self::configured(ports, TwoFactorConfig::default(), store, auth)
    }

    /// A world with the configuration `config` of the feature.
    pub fn configured<S: pqauth_two_factor::store::TwoFactorStore + 'static>(
        ports: TestPorts,
        config: TwoFactorConfig,
        store: impl FnOnce(&TestPorts) -> S,
        auth: impl FnOnce(
            pqauth_core::AuthBuilder<
                pqauth_core::BaseUrl,
                pqauth_core::WithStore<pqauth_testkit::MemoryStore>,
            >,
        ) -> pqauth_core::AuthBuilder<
            pqauth_core::BaseUrl,
            pqauth_core::WithStore<pqauth_testkit::MemoryStore>,
        >,
    ) -> Self {
        let feature = TwoFactor::new(config, store(&ports));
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
            next_session: AtomicU8::new(200),
        }
    }

    /// A world with limits that do not stop the requests of a test: 1000 requests of the
    /// credential class and for one identifier in a minute (ARC-7).
    pub fn without_limits() -> Self {
        Self::with(without_limits)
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

    /// Gives the time of the fake clock.
    pub fn now(&self) -> Timestamp {
        let micros = i64::try_from(self.ports.clock.now().as_micros()).unwrap();
        Timestamp::from_unix_micros(micros).unwrap()
    }

    pub fn advance(&self, by: Duration) {
        self.ports.clock.advance(by);
    }

    /// Gives a browser with a fresh session of `user`, with the method `password` (SES-5).
    /// The session row comes directly from the store.
    pub fn session_browser(&self, user: UserId, n: u8) -> Browser {
        let parsed = token::generate(
            TokenKind::Session,
            &FakeEntropy::with_seed(1_000 + u64::from(n)),
        )
        .unwrap();
        let now = self.now();
        let later = Timestamp::from_unix_micros(now.unix_micros() + 86_400_000_000).unwrap();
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
            session,
            token_digest: token::digest(&parsed),
            methods: vec![MethodRecord {
                method: AuthMethod::Password,
                strength: Strength::Symmetric,
                at: now,
            }],
        };
        now_or_never(self.ports.store.create_session(&rows))
            .unwrap()
            .unwrap();
        let mut browser = Browser::default();
        browser.cookies.insert(
            String::from(SESSION_COOKIE),
            parsed.expose_secret().to_owned(),
        );
        browser
    }

    /// Signs `user` in with an email link through the kernel (ARC-5). Gives the outcome.
    pub fn first_factor(&self, user: UserId) -> SignInOutcome {
        let cx = Cx::new(&self.auth, Caller::default());
        let attempt = Authenticated::new(user).method(AuthMethod::EmailLink, Strength::Symmetric);
        now_or_never(complete_sign_in(&cx, attempt))
            .unwrap()
            .unwrap()
    }

    /// Signs `user` in with a first factor, and gives the challenge and a browser with the
    /// binding cookie (API-7). The sign-in must ask for a challenge.
    pub fn pending(&self, user: UserId) -> (ChallengeId, Browser) {
        let SignInOutcome::ChallengeRequired {
            challenge, binding, ..
        } = self.first_factor(user)
        else {
            panic!("the sign-in did not ask for a challenge");
        };
        let mut browser = Browser::default();
        browser.cookies.insert(
            String::from(CHALLENGE_COOKIE),
            binding.expose_secret().to_owned(),
        );
        (challenge, browser)
    }

    /// Gives the TOTP code of `secret` (base32) at the time of the fake clock.
    pub fn code(&self, secret: &str) -> String {
        self.code_at(secret, 0)
    }

    /// Gives the TOTP code of `secret` (base32) for the time step `offset` steps from now.
    pub fn code_at(&self, secret: &str, offset: i64) -> String {
        let key = base32::decode(secret).unwrap();
        let seconds = u64::try_from(self.now().unix_micros() / 1_000_000).unwrap();
        let step = totp::step_at(seconds).checked_add_signed(offset).unwrap();
        totp::code(&key, step, totp::DIGITS)
            .unwrap()
            .expose_secret()
            .clone()
    }

    /// Enrolls and confirms TOTP for `user` with a fresh session. Gives the base32 secret
    /// and the recovery codes. After this call, the clock is at the next time step, thus
    /// the code of the confirmation is not the current code.
    pub fn enrolled(&self, user: UserId) -> (String, Vec<String>) {
        let n = self.next_session.fetch_add(1, Ordering::SeqCst);
        let mut browser = self.session_browser(user, n);
        let response = browser.post(self, "/v1/two-factor/totp/enroll", "{}");
        assert_eq!(response.status(), 200, "{}", text(&response));
        let secret = json(&response)["secret"].as_str().unwrap().to_owned();
        let body = serde_json::json!({"code": self.code(&secret)}).to_string();
        let response = browser.post(self, "/v1/two-factor/totp/confirm", &body);
        assert_eq!(response.status(), 200, "{}", text(&response));
        let codes = json(&response)["recovery_codes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|code| code.as_str().unwrap().to_owned())
            .collect();
        self.advance(Duration::from_secs(totp::STEP_SECONDS));
        (secret, codes)
    }

    /// Answers the challenge `id` from `browser` with the body `body`.
    pub fn verify(
        &self,
        browser: &mut Browser,
        id: ChallengeId,
        body: &serde_json::Value,
    ) -> Response<Buffered> {
        browser.post(
            self,
            &format!("/v1/challenges/{id}/verify"),
            &body.to_string(),
        )
    }

    /// Runs the spawned tasks, and gives the messages of the outbox.
    pub fn messages(&self) -> Vec<OutboundEmail> {
        while self.ports.spawner.run_until_idle() > 0 {}
        self.ports.outbox.messages()
    }
}

/// Sets limits that do not stop the requests of a test: 1000 requests of the credential
/// class and for one identifier in a minute (ARC-7).
pub fn without_limits(
    builder: pqauth_core::AuthBuilder<
        pqauth_core::BaseUrl,
        pqauth_core::WithStore<pqauth_testkit::MemoryStore>,
    >,
) -> pqauth_core::AuthBuilder<
    pqauth_core::BaseUrl,
    pqauth_core::WithStore<pqauth_testkit::MemoryStore>,
> {
    let minute = Duration::from_mins(1);
    builder.rate_limits(RateLimits {
        credential: Limit::new(1000, minute),
        identifier: Limit::new(1000, minute),
        ..RateLimits::default()
    })
}

/// A browser: it keeps the cookies, and it sends the fetch metadata of a same-origin request.
#[derive(Debug, Default, Clone)]
pub struct Browser {
    pub cookies: BTreeMap<String, String>,
}

impl Browser {
    /// Makes a request with `method` and a JSON body (ARC-7).
    pub fn request(&self, method: Method, path: &str, body: &str) -> Request<Buffered> {
        let mut request = Request::builder()
            .method(method)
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

    /// Sends a request and keeps the cookies of the response.
    pub fn send(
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

    pub fn post(&mut self, world: &World, path: &str, body: &str) -> Response<Buffered> {
        self.send(world, Method::POST, path, body)
    }

    pub fn get(&mut self, world: &World, path: &str) -> Response<Buffered> {
        self.send(world, Method::GET, path, "")
    }

    pub fn delete(&mut self, world: &World, path: &str) -> Response<Buffered> {
        self.send(world, Method::DELETE, path, "")
    }
}

pub fn text(response: &Response<Buffered>) -> String {
    String::from_utf8_lossy(response.body().bytes()).into_owned()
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
