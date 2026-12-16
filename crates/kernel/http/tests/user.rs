//! The routes of the current user: `GET /v1/user`, `PATCH /v1/user` and
//! `GET /v1/user/sign-in-methods` (API-9, ADM-1, SES-4).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::sync::Arc;

use http::header::CONTENT_TYPE;
use http::{Method, Request, Response};
use pqauth_core::contracts::{
    Contracts, FactorKind, FactorVerifier, FirstFactorStatus, ProviderView, SecondFactorStatus,
    StepUpMethod, StepUpOffer,
};
use pqauth_core::events::{Actor, EventKind};
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::operation::OperationId;
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::Route;
use pqauth_core::user::UserStore as _;
use pqauth_core::{AuthError, Cx, ErrorCode};
use pqauth_http::{AuthService, Buffered, ClientAddressSource};
use pqauth_testkit::{MemoryEventSink, TestPorts, now_or_never};
use pqauth_types::{ChallengeId, UserId};
use serde_json::{Value, json};
use world::{Browser, TestFeature, World, json as body, plain, problem, text};

const USER: &str = "/v1/user";

fn expect_problem(response: &Response<Buffered>, status: u16, code: &str) {
    assert_eq!(
        problem(response),
        (status, code.to_owned()),
        "{}",
        text(response)
    );
}

fn json_body(mut request: Request<Buffered>) -> Request<Buffered> {
    let media_type = "application/json".parse().unwrap();
    request.headers_mut().insert(CONTENT_TYPE, media_type);
    request
}

/// Sends `PATCH /v1/user` with the JSON body `change`.
fn patch(world: &World, browser: &mut Browser, change: &Value) -> Response<Buffered> {
    let request = json_body(browser.request(Method::PATCH, USER, &change.to_string()));
    let response = world.send(request);
    browser.apply(&response);
    response
}

/// A world with a sink that keeps the audit events.
fn recorded() -> (World, MemoryEventSink) {
    let events = MemoryEventSink::default();
    let ports = TestPorts::new();
    let auth = pqauth_testkit::builder(&ports)
        .unwrap()
        .feature(TestFeature { two_factor: false })
        .event_sink(events.clone())
        .build()
        .unwrap();
    let service = AuthService::builder(auth.clone())
        .client_address(ClientAddressSource::Socket)
        .build()
        .unwrap();
    let world = World {
        ports,
        auth,
        service,
    };
    (world, events)
}

fn signed_in(world: &World) -> (UserId, Browser) {
    let user = world.user(1);
    (user, world.signed_in(user))
}

#[test]
fn api_2_the_user_route_gives_the_current_user_and_no_store() {
    let world = World::new();
    let (user, mut browser) = signed_in(&world);
    let response = browser.send(&world, Method::GET, USER, "");
    assert_eq!(response.status(), 200, "{}", text(&response));
    assert_eq!(
        body(&response),
        json!({
            "id": user.to_string(),
            "email": "user1@example.com",
            "email_verified": true,
            "name": "User 1",
        })
    );
    assert_eq!(response.headers()["cache-control"], "no-store");
}

#[test]
fn api_2_a_change_of_the_user_sets_the_name_and_the_image() {
    let world = World::new();
    let (user, mut browser) = signed_in(&world);
    let change = json!({ "name": "Ada", "image_url": "https://img.example.com/ada.png" });
    let response = patch(&world, &mut browser, &change);
    assert_eq!(response.status(), 200, "{}", text(&response));
    let expected = json!({
        "id": user.to_string(),
        "email": "user1@example.com",
        "email_verified": true,
        "name": "Ada",
        "image_url": "https://img.example.com/ada.png",
    });
    assert_eq!(body(&response), expected);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let response = browser.send(&world, Method::GET, USER, "");
    assert_eq!(body(&response), expected);
}

#[test]
fn api_2_null_clears_a_field_of_the_user_and_an_omitted_field_stays() {
    let world = World::new();
    let (_, mut browser) = signed_in(&world);
    patch(
        &world,
        &mut browser,
        &json!({ "image_url": "https://img.example.com/ada.png" }),
    );
    let cleared = body(&patch(&world, &mut browser, &json!({ "name": null })));
    assert!(cleared.get("name").is_none(), "{cleared}");
    assert_eq!(cleared["image_url"], "https://img.example.com/ada.png");
    let cleared = body(&patch(&world, &mut browser, &json!({ "image_url": null })));
    assert!(cleared.get("image_url").is_none(), "{cleared}");
}

#[test]
fn adm_1_a_user_cannot_change_the_address_or_a_role_with_the_user_route() {
    let world = World::new();
    let (user, mut browser) = signed_in(&world);
    let change = json!({
        "id": "0193a5e3-0000-7000-8000-000000000000",
        "email": "other@example.com",
        "email_verified": false,
        "role": "admin",
        "roles": ["admin"],
        "name": "Ada",
    });
    let response = patch(&world, &mut browser, &change);
    assert_eq!(
        body(&response),
        json!({
            "id": user.to_string(),
            "email": "user1@example.com",
            "email_verified": true,
            "name": "Ada",
        })
    );
}

#[test]
fn adm_1_the_user_route_refuses_the_same_names_as_the_admin_route() {
    let world = World::new();
    let (_, mut browser) = signed_in(&world);
    for (name, code) in [
        (String::new(), "required"),
        (String::from(" \t"), "required"),
        ("é".repeat(101), "too_long"),
        (String::from("Ada\nLovelace"), "invalid"),
    ] {
        let response = patch(&world, &mut browser, &json!({ "name": name }));
        expect_problem(&response, 422, "validation_failed");
        let error = &body(&response)["errors"][0];
        assert_eq!(error["field"], "name");
        assert_eq!(error["code"], code, "{name:?}");
    }
    let longest = "é".repeat(100);
    let response = patch(&world, &mut browser, &json!({ "name": longest }));
    assert_eq!(body(&response)["name"], longest);
}

#[test]
fn org_1_the_user_route_refuses_the_same_image_addresses_as_the_logo() {
    let world = World::new();
    let (_, mut browser) = signed_in(&world);
    let host = "https://img.example.com/";
    let longest = format!("{host}{}", "a".repeat(2048 - host.len()));
    for (url, code) in [
        (String::new(), "invalid"),
        (String::from("http://img.example.com/a.png"), "invalid"),
        (String::from("javascript:alert(1)"), "invalid"),
        (String::from("https:///a.png"), "invalid"),
        (
            String::from("https://img.example.com@other.example/a"),
            "invalid",
        ),
        (String::from("https://img.example.com/\"a"), "invalid"),
        (String::from("https://img.example.com/é"), "invalid"),
        (format!("{longest}a"), "too_long"),
    ] {
        let response = patch(&world, &mut browser, &json!({ "image_url": url }));
        expect_problem(&response, 422, "validation_failed");
        let error = &body(&response)["errors"][0];
        assert_eq!(error["field"], "image_url");
        assert_eq!(error["code"], code, "{url}");
    }
    let response = patch(&world, &mut browser, &json!({ "image_url": longest }));
    assert_eq!(body(&response)["image_url"], longest);
}

#[test]
fn plt_2_a_change_of_the_user_records_the_names_of_the_changed_fields() {
    let (world, events) = recorded();
    let (user, mut browser) = signed_in(&world);
    let changes = || -> Vec<(Vec<&'static str>, Actor)> {
        let events = events.events().into_iter();
        events
            .filter_map(|event| match event.kind {
                EventKind::UserChanged(change) => Some((change.fields, event.actor)),
                _ => None,
            })
            .collect()
    };
    // The name is equal to the present name. Thus it is no change.
    patch(&world, &mut browser, &json!({ "name": "User 1" }));
    assert_eq!(changes(), []);
    let change = json!({ "name": "User 1", "image_url": "https://img.example.com/a" });
    patch(&world, &mut browser, &change);
    patch(&world, &mut browser, &json!({ "name": "Ada" }));
    assert_eq!(
        changes(),
        [
            (vec!["image_url"], Actor::User(user)),
            (vec!["name"], Actor::User(user)),
        ]
    );
}

#[test]
fn ses_1_the_user_routes_refuse_a_request_with_no_session() {
    let world = World::new();
    let response = Browser::default().send(&world, Method::GET, USER, "");
    expect_problem(&response, 401, "unauthenticated");
    let response = Browser::default().send(&world, Method::GET, METHODS, "");
    expect_problem(&response, 401, "unauthenticated");
    let response = patch(&world, &mut Browser::default(), &json!({ "name": "Ada" }));
    expect_problem(&response, 401, "unauthenticated");
}

#[test]
fn api_4_the_user_routes_accept_a_bearer_session() {
    let world = World::new();
    let user = world.user(1);
    let sign_in = format!(r#"{{"user":"{user}","token_transport":"body"}}"#);
    let response = world.send(plain(Method::POST, "/v1/sign-in/test", &sign_in));
    let token = body(&response)["session_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let bearer = |mut request: Request<Buffered>| {
        let value = format!("Bearer {token}").parse().unwrap();
        request.headers_mut().insert("authorization", value);
        world.send(request)
    };
    let response = bearer(plain(Method::GET, USER, ""));
    assert_eq!(body(&response)["id"], user.to_string());
    let response = bearer(plain(Method::GET, METHODS, ""));
    assert_eq!(body(&response)["password"], false);
    let change = json_body(plain(Method::PATCH, USER, r#"{"name":"Ada"}"#));
    assert_eq!(body(&bearer(change))["name"], "Ada");
}

#[test]
fn sto_19_the_user_routes_refuse_the_session_of_a_deleted_account() {
    let world = World::new();
    let (user, mut browser) = signed_in(&world);
    let at = pqauth_types::Timestamp::from_unix_micros(0).unwrap();
    assert_eq!(
        now_or_never(world.ports.store.delete_user(user, at)),
        Some(Ok(true))
    );
    let (mut other, mut third) = (browser.clone(), browser.clone());
    let response = third.send(&world, Method::GET, METHODS, "");
    expect_problem(&response, 401, "unauthenticated");
    let response = browser.send(&world, Method::GET, USER, "");
    expect_problem(&response, 401, "unauthenticated");
    let response = patch(&world, &mut other, &json!({ "name": "Ada" }));
    expect_problem(&response, 401, "unauthenticated");
}

// GET /v1/user/sign-in-methods

const METHODS: &str = "/v1/user/sign-in-methods";

/// The sign-in methods that a feature gives for each user.
#[derive(Clone, Copy, Default)]
struct Methods {
    /// `Some(false)` is a password that waits for a reset.
    password: Option<bool>,
    provider: bool,
    second_factor: bool,
    recovery_codes: bool,
}

impl FirstFactorStatus for Methods {
    fn feature(&self) -> FeatureId {
        FeatureId::OAuthClient
    }

    fn has_first_factor<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async { Ok(true) })
    }

    fn linked_providers<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<Vec<ProviderView>, AuthError>> {
        let github = ProviderView {
            id: String::from("github"),
            name: String::from("GitHub"),
        };
        Box::pin(async { Ok(self.provider.then_some(github).into_iter().collect()) })
    }

    fn step_up<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<Option<StepUpOffer>, AuthError>> {
        let method = StepUpMethod::Password;
        let offer = self.password.map(|usable| StepUpOffer { method, usable });
        Box::pin(async move { Ok(offer) })
    }
}

impl SecondFactorStatus for Methods {
    fn has_second_factor<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async { Ok(self.second_factor) })
    }
}

/// The verifier of the recovery codes, and of the email codes.
struct Verifier(FactorKind, bool);

impl FactorVerifier for Verifier {
    fn kind(&self) -> FactorKind {
        self.0
    }

    fn verify<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
        _challenge: Option<ChallengeId>,
        _answer: RawInput<'a>,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async { Err(AuthError::new(ErrorCode::InvalidCredentials)) })
    }

    fn available<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _user: UserId,
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async { Ok(self.1) })
    }
}

impl Feature for Methods {
    fn id(&self) -> FeatureId {
        FeatureId::OAuthClient
    }

    fn routes(&self) -> &'static [Route] {
        &[]
    }

    fn contracts(&self, reg: &mut Contracts) {
        let codes = Verifier(FactorKind::RecoveryCode, self.recovery_codes);
        reg.first_factor_status(Arc::new(*self));
        reg.second_factor_status(Arc::new(*self));
        reg.factor_verifier(Arc::new(codes));
        reg.factor_verifier(Arc::new(Verifier(FactorKind::EmailCode, true)));
    }

    fn call<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _op: OperationId,
        _input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        Box::pin(async { Err(AuthError::new(ErrorCode::NotFound)) })
    }
}

/// Gives the answer of the route for an account with `methods`.
fn sign_in_methods(methods: Methods) -> Value {
    let ports = TestPorts::new();
    let auth = pqauth_testkit::builder(&ports)
        .unwrap()
        .feature(TestFeature { two_factor: false })
        .feature(methods)
        .build()
        .unwrap();
    let service = AuthService::builder(auth.clone())
        .client_address(ClientAddressSource::Socket)
        .build()
        .unwrap();
    let world = World {
        ports,
        auth,
        service,
    };
    let (_, mut browser) = signed_in(&world);
    let response = browser.send(&world, Method::GET, METHODS, "");
    assert_eq!(response.status(), 200, "{}", text(&response));
    assert_eq!(response.headers()["cache-control"], "no-store");
    body(&response)
}

#[test]
fn oac_5_the_sign_in_methods_have_the_password_the_providers_and_the_factors() {
    let all = Methods {
        password: Some(true),
        provider: true,
        second_factor: true,
        recovery_codes: true,
    };
    assert_eq!(
        sign_in_methods(all),
        json!({
            "password": true,
            "providers": [{ "id": "github", "name": "GitHub" }],
            "factors": ["totp", "recovery_code"],
        })
    );
}

#[test]
fn oac_5_the_sign_in_methods_of_an_account_with_no_method_are_empty() {
    // An email code is not an enrolled factor (TFA-6), and with no second factor the account
    // has no recovery code.
    let codes = Methods {
        recovery_codes: true,
        ..Methods::default()
    };
    assert_eq!(
        sign_in_methods(codes),
        json!({ "password": false, "providers": [], "factors": [] })
    );
}

#[test]
fn ses_11_a_password_that_waits_for_a_reset_is_a_password_of_the_account() {
    let locked = Methods {
        password: Some(false),
        second_factor: true,
        ..Methods::default()
    };
    // The last recovery code was used. Thus the list does not have it.
    assert_eq!(
        sign_in_methods(locked),
        json!({ "password": true, "providers": [], "factors": ["totp"] })
    );
}
