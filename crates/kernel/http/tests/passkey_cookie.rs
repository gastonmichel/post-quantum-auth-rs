//! The cookie of a passkey sign-in (API-4, PKY-10).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use core::time::Duration;
use std::sync::Arc;

use http::header::{CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE};
use http::{Method, Request, Response};
use pqauth_core::contracts::Contracts;
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::operation::{ClientState, Effects, Operation, OperationId};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::{
    InputSource, Method as RouteMethod, OperationDoc, RateClass, Requirement, Route,
};
use pqauth_core::sign_in::PASSKEY_COOKIE;
use pqauth_core::{Auth, AuthError, Cx};
use pqauth_http::{AuthService, Buffered, ClientAddressSource, PeerAddress};
use pqauth_testkit::{MemoryKeyValue, TestPorts, fixtures, now_or_never};
use serde_json::{Value, json};

struct Options;

impl Operation for Options {
    const ID: OperationId = OperationId::new("test.options");
    type Input = String;
    type Output = String;
}

static ROUTES: [Route; 1] = [Route {
    method: RouteMethod::Post,
    path: "/options",
    operation: Options::ID,
    input: InputSource::Json,
    requires: Requirement::Anonymous,
    rate_class: RateClass::Default,
    browser_only: false,
    describe: || OperationDoc::of::<Options>("Options.", &[]),
}];

/// A feature that gives the passkey cookie that it sees, and sets a new one.
struct Echo;

impl Feature for Echo {
    fn id(&self) -> FeatureId {
        FeatureId::Passkeys
    }

    fn routes(&self) -> &'static [Route] {
        &ROUTES
    }

    fn contracts(&self, _reg: &mut Contracts) {}

    fn call<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        _op: OperationId,
        _input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        let cookie = cx.caller().passkey_challenge.as_ref();
        let body = json!({"cookie": cookie.map(|cookie| cookie.expose_secret().clone())});
        let mut effects = Effects::default();
        effects.client_state.push(ClientState {
            name: PASSKEY_COOKIE,
            value: Some(String::from("challenge")),
            max_age: Duration::from_mins(5),
        });
        Box::pin(async move {
            Ok(RawReply {
                body: body.to_string().into_bytes(),
                effects,
            })
        })
    }
}

fn send(base: &str, jar: Option<&str>) -> Response<Buffered> {
    let ports = TestPorts::new();
    let auth = Auth::builder_unchecked()
        .base_url(base)
        .unwrap()
        .store(ports.store.clone())
        .keyring(fixtures::keyring())
        .runtime(ports.runtime())
        .entropy(ports.entropy())
        .mailer(ports.outbox.clone())
        .key_value(MemoryKeyValue::new(Arc::new(ports.clock.clone())))
        .feature(Echo)
        .build()
        .unwrap();
    let service = AuthService::builder(auth)
        .client_address(ClientAddressSource::Socket)
        .build()
        .unwrap();
    let mut request = Request::builder()
        .method(Method::POST)
        .uri("/options")
        .header(CONTENT_TYPE, "application/json")
        .header(ORIGIN, base)
        .header("sec-fetch-site", "same-origin");
    if let Some(jar) = jar {
        request = request.header(COOKIE, jar);
    }
    let mut request = request.body(Buffered::from(b"{}".to_vec())).unwrap();
    let address = PeerAddress("192.0.2.10".parse().unwrap());
    request.extensions_mut().insert(address);
    now_or_never(service.handle(request)).unwrap()
}

fn body(response: &Response<Buffered>) -> Value {
    serde_json::from_slice(response.body().bytes()).unwrap()
}

fn cookies(response: &Response<Buffered>) -> Vec<&str> {
    let values = response.headers().get_all(SET_COOKIE).iter();
    values.map(|value| value.to_str().unwrap()).collect()
}

#[test]
fn pky_10_api_4_the_passkey_cookie_is_strict_and_the_caller_gets_it() {
    let jar = "__Host-pqauth.passkey=sent; __Host-pqauth.challenge=other";
    let response = send(fixtures::BASE_URL, Some(jar));
    assert_eq!(response.status(), 200);
    assert_eq!(body(&response)["cookie"], "sent");
    assert_eq!(
        cookies(&response),
        ["__Host-pqauth.passkey=challenge; Path=/; Max-Age=300; Secure; HttpOnly; SameSite=Strict"]
    );
    let none = send(fixtures::BASE_URL, Some("__Host-pqauth.challenge=other"));
    assert_eq!(body(&none)["cookie"], Value::Null);
}

#[test]
fn pky_10_api_4_on_plain_http_localhost_the_passkey_cookie_has_no_prefix() {
    let base = "http://localhost:3000";
    let local = send(base, Some("pqauth.passkey=sent"));
    assert_eq!(body(&local)["cookie"], "sent");
    assert_eq!(
        cookies(&local),
        ["pqauth.passkey=challenge; Path=/; Max-Age=300; HttpOnly; SameSite=Strict"]
    );
}
