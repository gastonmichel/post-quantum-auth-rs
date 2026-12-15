//! The `SameSite` value of the known-device cookie with and without the setting
//! `confirm_provider_sign_in`, when the server sets the cookie and when it clears the cookie
//! (SES-12, API-4).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use core::time::Duration;

use http::header::{CONTENT_TYPE, SET_COOKIE};
use http::{Method, Request};
use pqauth_core::contracts::Contracts;
use pqauth_core::device::DEVICE_COOKIE;
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::operation::{ClientState, Effects, Operation, OperationId};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::{
    InputSource, Method as RouteMethod, OperationDoc, RateClass, Requirement, Route,
};
use pqauth_core::session::SessionConfig;
use pqauth_core::sign_in::CHALLENGE_COOKIE;
use pqauth_core::{AuthError, Cx};
use pqauth_http::{AuthService, Buffered, ClientAddressSource, PeerAddress};
use pqauth_testkit::{TestPorts, now_or_never};

struct SetCookies;

impl Operation for SetCookies {
    const ID: OperationId = OperationId::new("credentials.test_cookies");
    type Input = ();
    type Output = ();
}

static ROUTES: [Route; 1] = [Route {
    method: RouteMethod::Post,
    path: "/v1/test/cookies",
    operation: SetCookies::ID,
    input: InputSource::Json,
    requires: Requirement::Anonymous,
    rate_class: RateClass::Default,
    browser_only: false,
    describe: || OperationDoc::of::<SetCookies>("Sets and clears cookies.", &[]),
}];

/// A feature that sets the known-device cookie, and clears it and the challenge cookie.
struct Cookies;

impl Feature for Cookies {
    fn id(&self) -> FeatureId {
        FeatureId::Credentials
    }

    fn routes(&self) -> &'static [Route] {
        &ROUTES
    }

    fn contracts(&self, _reg: &mut Contracts) {}

    fn call<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _op: OperationId,
        _input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        let state = |name, value| ClientState {
            name,
            value,
            max_age: Duration::from_mins(1),
        };
        let effects = Effects {
            client_state: vec![
                state(DEVICE_COOKIE, Some(String::from("pqd_a"))),
                state(DEVICE_COOKIE, None),
                state(CHALLENGE_COOKIE, None),
            ],
            ..Effects::default()
        };
        Box::pin(async {
            Ok(RawReply {
                body: b"null".to_vec(),
                effects,
            })
        })
    }
}

fn cookies(confirm: bool) -> Vec<String> {
    let mut sessions = SessionConfig::default();
    sessions.confirm_provider_sign_in = confirm;
    let auth = pqauth_testkit::builder(&TestPorts::new())
        .unwrap()
        .sessions(sessions)
        .feature(Cookies)
        .build()
        .unwrap();
    let service = AuthService::builder(auth)
        .client_address(ClientAddressSource::Socket)
        .build()
        .unwrap();
    let mut request = Request::builder()
        .method(Method::POST)
        .uri("/v1/test/cookies")
        .header(CONTENT_TYPE, "application/json")
        .body(Buffered::from(b"{}".to_vec()))
        .unwrap();
    request
        .extensions_mut()
        .insert(PeerAddress("192.0.2.10".parse().unwrap()));
    let response = now_or_never(service.handle(request)).unwrap();
    let headers = response.headers().get_all(SET_COOKIE).iter();
    headers
        .map(|value| value.to_str().unwrap().to_owned())
        .collect()
}

#[test]
fn ses_12_api_4_the_setting_changes_only_the_same_site_value_of_the_known_device_cookie() {
    for (confirm, value) in [(false, "Strict"), (true, "Lax")] {
        let rest = "Secure; HttpOnly; SameSite=";
        assert_eq!(
            cookies(confirm),
            [
                format!("__Host-pqauth.device=pqd_a; Path=/; Max-Age=60; {rest}{value}"),
                format!("__Host-pqauth.device=; Path=/; Max-Age=0; {rest}{value}"),
                format!("__Host-pqauth.challenge=; Path=/; Max-Age=0; {rest}Strict"),
            ]
        );
    }
}
