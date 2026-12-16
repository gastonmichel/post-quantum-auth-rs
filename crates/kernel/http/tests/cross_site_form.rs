//! A route that accepts a form from each site, and the cookie of an authorization request
//! (API-4, API-5, OAP-7).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use core::time::Duration;
use std::sync::Arc;

use http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE};
use http::{Method, Request, Response};
use pqauth_codec::origin::TrustedOrigins;
use pqauth_core::contracts::Contracts;
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::operation::{ClientState, Effects, Operation, OperationId};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::{
    InputSource, Method as RouteMethod, OperationDoc, RateClass, Requirement, Route,
};
use pqauth_core::sign_in::OAUTH_AUTHORIZE_COOKIE;
use pqauth_core::{Auth, AuthError, Cx};
use pqauth_http::{AuthService, Buffered, ClientAddressSource, PeerAddress};
use pqauth_testkit::{MemoryKeyValue, TestPorts, fixtures, now_or_never};
use serde_json::{Value, json};

macro_rules! operation {
    ($name:ident = $id:literal) => {
        struct $name;

        impl Operation for $name {
            const ID: OperationId = OperationId::new($id);
            type Input = String;
            type Output = String;
        }
    };
}

operation!(Open = "test.open");
operation!(Closed = "test.closed");

const fn route(
    path: &'static str,
    operation: OperationId,
    describe: fn() -> OperationDoc,
) -> Route {
    Route {
        method: RouteMethod::Post,
        path,
        operation,
        input: InputSource::Form,
        requires: Requirement::Anonymous,
        rate_class: RateClass::Default,
        browser_only: true,
        describe,
    }
}

static ROUTES: [Route; 2] = [
    route("/open", Open::ID, || OperationDoc::of::<Open>("Open.", &[])),
    route("/closed", Closed::ID, || {
        OperationDoc::of::<Closed>("Closed.", &[])
    }),
];

/// A feature that gives what it sees of the caller, and sets the cookie.
struct Echo;

impl Feature for Echo {
    fn id(&self) -> FeatureId {
        FeatureId::OAuthClient
    }

    fn routes(&self) -> &'static [Route] {
        &ROUTES
    }

    fn contracts(&self, _reg: &mut Contracts) {}

    fn accepts_each_site(&self, op: OperationId) -> bool {
        op == Open::ID
    }

    fn call<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        _op: OperationId,
        _input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        let caller = cx.caller();
        let cookie = caller.oauth_authorize.as_ref();
        let body = json!({
            "cookie": cookie.map(|cookie| cookie.expose_secret().clone()),
            "credential": caller.credential.is_some(),
            "api_key": caller.api_key.is_some(),
        });
        let mut effects = Effects::default();
        effects.client_state.push(ClientState {
            name: OAUTH_AUTHORIZE_COOKIE,
            value: Some(String::from("pqc_new")),
            max_age: Duration::from_mins(30),
        });
        Box::pin(async move {
            Ok(RawReply {
                body: body.to_string().into_bytes(),
                effects,
            })
        })
    }
}

fn send(base: Option<&str>, path: &str, headers: &[(&str, &str)]) -> Response<Buffered> {
    let ports = TestPorts::new();
    let auth = Auth::builder_unchecked()
        .base_url(base.unwrap_or(fixtures::BASE_URL))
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
        .bearer_transport(TrustedOrigins::default())
        .build()
        .unwrap();
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let mut request = request.body(Buffered::empty()).unwrap();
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

const COOKIES: &str = "__Host-pqauth.session=pqs_a; __Host-pqauth_authorize=pqc_a";
const SITE: &str = "sec-fetch-site";

#[test]
fn oap_7_only_a_route_that_accepts_each_site_gets_a_form_of_a_different_site() {
    let requests: [&[(&str, &str)]; 5] = [
        &[
            (ORIGIN.as_str(), "https://client.example"),
            (SITE, "cross-site"),
        ],
        &[(ORIGIN.as_str(), "null"), (SITE, "cross-site")],
        &[(ORIGIN.as_str(), "https://client.example")],
        &[(SITE, "none")],
        &[(COOKIE.as_str(), COOKIES)],
    ];
    for headers in requests {
        assert_eq!(send(None, "/open", headers).status(), 200, "{headers:?}");
        assert_eq!(send(None, "/closed", headers).status(), 403, "{headers:?}");
    }
}

#[test]
fn oap_7_a_route_that_accepts_each_site_gets_no_credential() {
    let same_site = |path, name: &str, value: &str| {
        let headers = [(name, value), (SITE, "same-origin")];
        let response = send(None, path, &headers);
        assert_eq!(response.status(), 200, "{name}");
        (body(&response), cookies(&response).len())
    };
    let nothing = json!({"cookie": null, "credential": false, "api_key": false});
    // The session cookie gives no session. Thus the service clears it only on the other route.
    let (seen, set) = same_site("/open", COOKIE.as_str(), COOKIES);
    assert_eq!(
        (seen, set),
        (
            json!({"cookie": "pqc_a", "credential": false, "api_key": false}),
            1
        )
    );
    let (seen, set) = same_site("/closed", COOKIE.as_str(), COOKIES);
    assert_eq!((&seen["credential"], set), (&json!(true), 2));
    for credential in ["Bearer pqs_a", "Bearer pqk_a"] {
        let (seen, set) = same_site("/open", AUTHORIZATION.as_str(), credential);
        assert_eq!((seen, set), (nothing.clone(), 1), "{credential}");
    }
}

#[test]
fn api_4_oap_7_the_authorization_cookie_is_lax_and_lives_30_minutes() {
    let site = [(SITE, "same-origin")];
    assert_eq!(
        cookies(&send(None, "/open", &site)),
        ["__Host-pqauth_authorize=pqc_new; Path=/; Max-Age=1800; Secure; HttpOnly; SameSite=Lax"]
    );
    let jar = [
        (SITE, "same-origin"),
        (COOKIE.as_str(), "pqauth_authorize=pqc_a"),
    ];
    let local = send(Some("http://localhost:3000"), "/open", &jar);
    assert_eq!(body(&local)["cookie"], "pqc_a");
    assert_eq!(
        cookies(&local),
        ["pqauth_authorize=pqc_new; Path=/; Max-Age=1800; HttpOnly; SameSite=Lax"]
    );
}
