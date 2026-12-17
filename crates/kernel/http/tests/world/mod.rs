//! The test world of the HTTP service: an `Auth` value with the fake ports, a test feature, and a browser.
#![allow(dead_code, unreachable_pub)]

use core::time::Duration;
use std::collections::BTreeMap;
use std::sync::Arc;

use http::header::{CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE};
use http::{Method, Request, Response};
use pqauth_codec::cookie::SetCookie;
use pqauth_codec::origin::{RedirectPolicy, TrustedOrigins};
use pqauth_core::contracts::{
    Authenticated, Contracts, FactorKind, FactorVerifier, GateDecision, SignInGate,
};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::mail::OutboundEmail;
use pqauth_core::operation::{Effects, Operation, OperationId};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::{
    InputSource, Method as RouteMethod, OperationDoc, RateClass, Requirement, Route,
};
use pqauth_core::session::{AuthMethod, Strength};
use pqauth_core::sign_in::{complete_sign_in, sign_in_reply};
use pqauth_core::user::User;
use pqauth_core::{Auth, AuthError, Cx, ErrorCode};
use pqauth_http::{AuthService, AuthServiceBuilder, Buffered, ClientAddressSource, PeerAddress};
use pqauth_testkit::{MemoryKeyValue, TestPorts, fixtures, now_or_never};
use pqauth_types::{ChallengeId, Email, UserId};
use serde::Deserialize;

/// The TOTP code that the fake verifier accepts.
pub const GOOD_CODE: &str = "123456";

/// The address of the test client.
pub const CLIENT: &str = "192.0.2.10";

pub struct World {
    pub ports: TestPorts,
    pub auth: Auth,
    pub service: AuthService,
}

impl World {
    /// A world with the test feature, and no second factor.
    pub fn new() -> Self {
        Self::with(TestFeature { two_factor: false }, |builder| builder)
    }

    /// A world where the gate asks for a TOTP code after the first factor.
    pub fn two_factor() -> Self {
        Self::with(TestFeature { two_factor: true }, |builder| builder)
    }

    pub fn with(
        feature: TestFeature,
        configure: impl FnOnce(AuthServiceBuilder) -> AuthServiceBuilder,
    ) -> Self {
        let ports = TestPorts::new();
        let auth = pqauth_testkit::builder(&ports)
            .unwrap()
            .feature(feature)
            .build()
            .unwrap();
        let builder = AuthService::builder(auth.clone())
            .client_address(ClientAddressSource::Socket)
            .bearer_transport(TrustedOrigins::default());
        let service = configure(builder).build().unwrap();
        Self {
            ports,
            auth,
            service,
        }
    }

    /// A world with the base URL `http://localhost:3000` (API-4).
    pub fn local() -> Self {
        let ports = TestPorts::new();
        let auth = Auth::builder_unchecked()
            .base_url("http://localhost:3000")
            .unwrap()
            .store(ports.store.clone())
            .keyring(fixtures::keyring())
            .runtime(ports.runtime())
            .entropy(ports.entropy())
            .mailer(ports.outbox.clone())
            .key_value(MemoryKeyValue::new(Arc::new(ports.clock.clone())))
            .feature(TestFeature { two_factor: false })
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

    /// Sends `request` from the peer address [`CLIENT`], if the request has no peer address.
    pub fn send(&self, mut request: Request<Buffered>) -> Response<Buffered> {
        if request.extensions().get::<PeerAddress>().is_none() {
            request
                .extensions_mut()
                .insert(PeerAddress(CLIENT.parse().unwrap()));
        }
        now_or_never(self.service.handle(request)).unwrap()
    }

    /// Writes the user `n` with a verified address, and gives its identifier.
    pub fn user(&self, n: u8) -> UserId {
        let id = fixtures::user_id(n);
        let micros = i64::try_from(fixtures::START.as_micros()).unwrap();
        self.ports.store.insert_user(User {
            id,
            email: Some(Email::new(format!("user{n}@example.com"))),
            email_verified_at: Some(pqauth_types::Timestamp::from_unix_micros(micros).unwrap()),
            name: Some(format!("User {n}")),
        });
        id
    }

    pub fn advance(&self, by: Duration) {
        self.ports.clock.advance(by);
    }

    /// Reads the last confirmation link of the outbox: the challenge and the link token.
    pub fn confirmation_link(&self) -> (ChallengeId, String) {
        self.ports.spawner.run_until_idle();
        let messages = self.ports.outbox.messages();
        let Some(OutboundEmail::DeviceConfirmation(message)) = messages.last() else {
            panic!("the outbox has no confirmation message");
        };
        let query = message.link.split_once('?').unwrap().1;
        let mut challenge = None;
        let mut token = None;
        for pair in query.split('&') {
            match pair.split_once('=').unwrap() {
                ("challenge", value) => challenge = Some(value.parse().unwrap()),
                ("token", value) => token = Some(value.to_owned()),
                _ => {}
            }
        }
        (challenge.unwrap(), token.unwrap())
    }

    /// Signs the user in with an email link in a new browser, and gives the browser with its session cookie.
    pub fn signed_in(&self, user: UserId) -> Browser {
        let mut browser = Browser::default();
        let response = browser.send(self, Method::POST, "/v1/sign-in/test", &sign_in_body(user));
        assert_eq!(response.status(), 200, "{}", text(&response));
        assert!(browser.cookie("__Host-pqauth.session").is_some());
        browser
    }
}

/// The body of the test sign-in route for `user`, with an email link.
pub fn sign_in_body(user: UserId) -> String {
    format!(r#"{{"user":"{user}"}}"#)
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

    pub fn request(&self, method: Method, path: &str, body: &str) -> Request<Buffered> {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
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
        // ARC-7: each POST must have the media type (decided on 2026-12-12).
        if request.method_ref() == Some(&Method::POST) {
            request = request.header(CONTENT_TYPE, "application/json");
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
}

/// A request with no cookie and no browser header: a server or a native client.
pub fn plain(method: Method, path: &str, body: &str) -> Request<Buffered> {
    let mut request = Request::builder().uri(path);
    // ARC-7: each POST must have the media type (decided on 2026-12-12).
    if method == Method::POST {
        request = request.header(CONTENT_TYPE, "application/json");
    }
    request
        .method(method)
        .body(Buffered::from(body.as_bytes().to_vec()))
        .unwrap()
}

pub fn text(response: &Response<Buffered>) -> String {
    String::from_utf8_lossy(response.body().bytes()).into_owned()
}

pub fn json(response: &Response<Buffered>) -> serde_json::Value {
    serde_json::from_slice(response.body().bytes()).unwrap()
}

/// Gives the status and the problem code of a problem response.
pub fn problem(response: &Response<Buffered>) -> (u16, String) {
    assert_eq!(
        response.headers()["content-type"],
        "application/problem+json"
    );
    let code = json(response)["code"].as_str().unwrap().to_owned();
    (response.status().as_u16(), code)
}

/// Gives the `Set-Cookie` header of the cookie `name`, if the response has one.
pub fn set_cookie(response: &Response<Buffered>, name: &str) -> Option<SetCookie> {
    response
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .map(|header| SetCookie::parse(header.to_str().unwrap()).unwrap())
        .find(|cookie| cookie.name == name)
}

macro_rules! test_operations {
    ($($name:ident = $id:literal;)+) => {$(
        pub struct $name;
        impl Operation for $name {
            const ID: OperationId = OperationId::new($id);
            type Input = ();
            type Output = ();
        }
    )+};
}

test_operations! {
    TestSignIn = "test.sign_in";
    UndeclaredSignIn = "test.undeclared_sign_in";
    Echo = "test.echo";
    QueryEcho = "test.query_echo";
    FormEcho = "test.form_echo";
    NoInputGet = "test.no_input_get";
    NoInputPost = "test.no_input_post";
    Redirect = "test.redirect";
    Cached = "test.cached";
    RootEcho = "test.root_echo";
    ResourceEcho = "test.resource_echo";
    RootResourceEcho = "test.root_resource_echo";
}

const fn route<O: Operation>(
    method: RouteMethod,
    path: &'static str,
    input: InputSource,
    requires: Requirement,
) -> Route {
    Route {
        method,
        path,
        operation: O::ID,
        input,
        requires,
        rate_class: RateClass::Credential,
        browser_only: false,
        describe: || OperationDoc::of::<Echo>("A test route.", &[]),
    }
}

static ROUTES: [Route; 12] = [
    Route {
        describe: || OperationDoc::of::<Echo>("A test route.", &[]).issues_session(),
        ..route::<TestSignIn>(
            RouteMethod::Post,
            "/v1/sign-in/test",
            InputSource::Json,
            Requirement::Anonymous,
        )
    },
    // API-4: this route issues a session, but its description does not declare it.
    route::<UndeclaredSignIn>(
        RouteMethod::Post,
        "/v1/sign-in/undeclared",
        InputSource::Json,
        Requirement::Anonymous,
    ),
    route::<Echo>(
        RouteMethod::Get,
        "/v1/test/echo/{name}",
        InputSource::Path,
        Requirement::Session,
    ),
    route::<QueryEcho>(
        RouteMethod::Get,
        "/v1/test/query",
        InputSource::Query,
        Requirement::Anonymous,
    ),
    route::<FormEcho>(
        RouteMethod::Post,
        "/v1/test/form",
        InputSource::Form,
        Requirement::Anonymous,
    ),
    route::<NoInputGet>(
        RouteMethod::Get,
        "/v1/test/none",
        InputSource::None,
        Requirement::Anonymous,
    ),
    route::<NoInputPost>(
        RouteMethod::Post,
        "/v1/test/none",
        InputSource::None,
        Requirement::Anonymous,
    ),
    route::<Redirect>(
        RouteMethod::Post,
        "/v1/test/redirect",
        InputSource::Json,
        Requirement::Anonymous,
    ),
    route::<Cached>(
        RouteMethod::Get,
        "/v1/test/cached",
        InputSource::None,
        Requirement::Anonymous,
    ),
    route::<RootEcho>(
        RouteMethod::Get,
        "/.well-known/oauth-authorization-server/{*issuer}",
        InputSource::Path,
        Requirement::Anonymous,
    ),
    route::<ResourceEcho>(
        RouteMethod::Get,
        "/.well-known/oauth-protected-resource/{*resource}",
        InputSource::Path,
        Requirement::Anonymous,
    ),
    route::<RootResourceEcho>(
        RouteMethod::Get,
        "/.well-known/oauth-protected-resource",
        InputSource::Path,
        Requirement::Anonymous,
    ),
];

/// The input of the test sign-in route.
#[derive(Deserialize)]
struct SignInBody {
    user: UserId,
    #[serde(default)]
    password: bool,
    #[serde(default = "yes")]
    persistent: bool,
}

const fn yes() -> bool {
    true
}

/// A feature with test routes. With `two_factor`, its gate asks for a TOTP code.
pub struct TestFeature {
    pub two_factor: bool,
}

struct AskTotp;

impl SignInGate for AskTotp {
    fn check<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _attempt: &'a Authenticated,
    ) -> BoxFuture<'a, Result<GateDecision, AuthError>> {
        Box::pin(async { Ok(GateDecision::Challenge(vec![FactorKind::Totp])) })
    }
}

/// A verifier that accepts the JSON body `{"code": "123456"}`.
struct TotpVerifier;

#[derive(Deserialize)]
struct CodeBody {
    code: String,
}

impl FactorVerifier for TotpVerifier {
    fn kind(&self) -> FactorKind {
        FactorKind::Totp
    }

    fn verify<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
        _challenge: Option<ChallengeId>,
        answer: RawInput<'a>,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        let correct = serde_json::from_slice::<CodeBody>(answer.body)
            .is_ok_and(|body| body.code == GOOD_CODE);
        Box::pin(async move {
            if correct {
                Ok(())
            } else {
                Err(AuthError::new(ErrorCode::InvalidCredentials))
            }
        })
    }
}

impl Feature for TestFeature {
    fn id(&self) -> FeatureId {
        FeatureId::Credentials
    }

    fn routes(&self) -> &'static [Route] {
        &ROUTES
    }

    fn contracts(&self, reg: &mut Contracts) {
        if self.two_factor {
            reg.sign_in_gate(Arc::new(AskTotp));
        }
        reg.factor_verifier(Arc::new(TotpVerifier));
    }

    fn call<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        op: OperationId,
        input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        Box::pin(async move {
            match op {
                TestSignIn::ID | UndeclaredSignIn::ID => {
                    let body: SignInBody = serde_json::from_slice(input.body)
                        .map_err(|_| AuthError::new(ErrorCode::ValidationFailed))?;
                    let method = if body.password {
                        AuthMethod::Password
                    } else {
                        AuthMethod::EmailLink
                    };
                    let attempt = Authenticated::new(body.user)
                        .method(method, Strength::Symmetric)
                        .persistent(body.persistent);
                    let outcome = complete_sign_in(cx, attempt).await?;
                    let reply = sign_in_reply(cx, outcome)?;
                    Ok(RawReply {
                        body: serde_json::to_vec(&reply.body).unwrap(),
                        effects: reply.effects,
                    })
                }
                Redirect::ID => {
                    let policy = RedirectPolicy::new(
                        cx.auth().base_url().clone(),
                        TrustedOrigins::default(),
                    );
                    let effects = Effects {
                        redirect: Some(policy.validate("/home").unwrap()),
                        ..Effects::default()
                    };
                    Ok(RawReply {
                        body: b"null".to_vec(),
                        effects,
                    })
                }
                Cached::ID => Ok(RawReply {
                    body: b"{}".to_vec(),
                    effects: Effects {
                        cache_for: Some(Duration::from_mins(5)),
                        ..Effects::default()
                    },
                }),
                _ => Ok(RawReply {
                    body: input.body.to_vec(),
                    effects: Effects::default(),
                }),
            }
        })
    }
}

/// Gives the text of the identifier of the fixture user `n`.
pub fn fixtures_user(n: u8) -> String {
    fixtures::user_id(n).to_string()
}
