//! An operation that declares an access token: the header `Authorization: Bearer`, and the
//! answers of RFC 6750 (OAP-13).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;

use http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, WWW_AUTHENTICATE};
use http::{Method, Request, Response};
use pqauth_codec::origin::TrustedOrigins;
use pqauth_core::contracts::Contracts;
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::operation::{Effects, Operation, OperationId};
use pqauth_core::ports::BoxFuture;
use pqauth_core::route::{
    InputSource, Method as RouteMethod, OperationDoc, RateClass, Requirement, Route,
};
use pqauth_core::{Auth, AuthError, Cx, ErrorCode, OAuthError};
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

operation!(Read = "test.read");
operation!(ReadForm = "test.read_form");
operation!(Token = "test.token");
operation!(Plain = "test.plain");

const fn route(
    method: RouteMethod,
    path: &'static str,
    operation: OperationId,
    describe: fn() -> OperationDoc,
) -> Route {
    Route {
        method,
        path,
        operation,
        input: match method {
            RouteMethod::Get => InputSource::None,
            _ => InputSource::Form,
        },
        requires: Requirement::Anonymous,
        rate_class: RateClass::Default,
        browser_only: false,
        describe,
    }
}

static ROUTES: [Route; 4] = [
    route(RouteMethod::Get, "/read", Read::ID, || {
        OperationDoc::of::<Read>("Read.", &[]).access_token()
    }),
    route(RouteMethod::Post, "/read", ReadForm::ID, || {
        OperationDoc::of::<ReadForm>("Read.", &[]).access_token()
    }),
    route(RouteMethod::Post, "/token", Token::ID, || {
        OperationDoc::of::<Token>("Token.", &[]).oauth_errors()
    }),
    route(RouteMethod::Post, "/plain", Plain::ID, || {
        OperationDoc::of::<Plain>("Plain.", &[])
    }),
];

/// A feature that gives what it sees of the caller. An access token with the name of an error
/// gives this error.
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
        op != Plain::ID
    }

    fn call<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        _op: OperationId,
        _input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        let caller = cx.caller();
        let token = caller.access_token.as_ref();
        let token = token.map(|token| token.expose_secret().as_str());
        let body = json!({
            "token": token,
            "basic": caller.client_credentials.is_some(),
            "credential": caller.credential.is_some(),
            "api_key": caller.api_key.is_some(),
        });
        let error = match token {
            Some("missing") => Some(AuthError::new(ErrorCode::Unauthenticated)),
            Some("invalid_token") => Some(OAuthError::InvalidToken.into()),
            Some("insufficient_scope") => Some(OAuthError::InsufficientScope.into()),
            _ => None,
        };
        Box::pin(async move {
            error.map_or_else(
                || {
                    Ok(RawReply {
                        body: body.to_string().into_bytes(),
                        effects: Effects::default(),
                    })
                },
                Err,
            )
        })
    }
}

fn service() -> AuthService {
    let ports = TestPorts::new();
    let auth = Auth::builder_unchecked()
        .base_url(fixtures::BASE_URL)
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
    AuthService::builder(auth)
        .client_address(ClientAddressSource::Socket)
        .bearer_transport(TrustedOrigins::default())
        .build()
        .unwrap()
}

const FORM: (&str, &str) = ("content-type", "application/x-www-form-urlencoded");

fn send(method: &Method, path: &str, headers: &[(&str, &str)]) -> Response<Buffered> {
    send_body(method, path, headers, b"")
}

fn send_body(
    method: &Method,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Response<Buffered> {
    let mut request = Request::builder().method(method).uri(path);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let mut request = request.body(Buffered::from(body.to_vec())).unwrap();
    let address = PeerAddress("192.0.2.10".parse().unwrap());
    request.extensions_mut().insert(address);
    now_or_never(service().handle(request)).unwrap()
}

fn json_body(response: &Response<Buffered>) -> Value {
    serde_json::from_slice(response.body().bytes()).unwrap()
}

#[test]
fn oap_13_only_an_operation_with_the_declaration_gets_the_access_token() {
    let bearer = (AUTHORIZATION.as_str(), "bearer  pqa_a ");
    for method in [Method::GET, Method::POST] {
        let seen = json_body(&send(&method, "/read", &[FORM, bearer]));
        assert_eq!(seen["token"], "pqa_a", "{method}");
    }
    for path in ["/token", "/plain"] {
        let seen = json_body(&send(&Method::POST, path, &[FORM, bearer]));
        assert_eq!(seen["token"], Value::Null, "{path}");
    }
}

/// Gives the status, the header `WWW-Authenticate` and the code of the body.
fn answer(token: &str) -> (u16, String, Value) {
    let bearer = format!("Bearer {token}");
    let response = send(&Method::GET, "/read", &[(AUTHORIZATION.as_str(), &bearer)]);
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    let challenge = response.headers()[WWW_AUTHENTICATE].to_str().unwrap();
    let challenge = challenge.to_owned();
    (
        response.status().as_u16(),
        challenge,
        json_body(&response)["error"].clone(),
    )
}

#[test]
fn oap_13_a_refused_access_token_gives_the_challenge_with_the_code() {
    assert_eq!(
        answer("invalid_token"),
        (
            401,
            String::from("Bearer realm=\"pqauth\", error=\"invalid_token\""),
            json!("invalid_token"),
        )
    );
    assert_eq!(
        answer("insufficient_scope"),
        (
            403,
            String::from("Bearer realm=\"pqauth\", error=\"insufficient_scope\""),
            json!("insufficient_scope"),
        )
    );
}

#[test]
fn oap_13_a_request_with_no_access_token_gets_a_challenge_with_no_code() {
    let response = send(
        &Method::GET,
        "/read",
        &[(AUTHORIZATION.as_str(), "Bearer missing")],
    );
    assert_eq!(response.status(), 401);
    let headers = response.headers();
    assert_eq!(headers[WWW_AUTHENTICATE], "Bearer realm=\"pqauth\"");
    assert!(!headers.contains_key(CONTENT_TYPE));
    assert_eq!(response.body().bytes(), b"");
}

#[test]
fn oap_13_a_post_with_the_header_can_have_no_body_and_no_media_type() {
    let bearer = (AUTHORIZATION.as_str(), "Bearer pqa_a");
    let response = send(&Method::POST, "/read", &[bearer]);
    assert_eq!(response.status(), 200);
    assert_eq!(json_body(&response)["token"], "pqa_a");
    let seen = json_body(&send(&Method::POST, "/read", &[]));
    assert_eq!(seen["token"], Value::Null);
    // A different media type stays an error. The other forms must have their type.
    let wrong = ("content-type", "application/json");
    assert_eq!(send(&Method::POST, "/read", &[bearer, wrong]).status(), 415);
    assert_eq!(send(&Method::POST, "/token", &[]).status(), 415);
}

#[test]
fn api_3_oap_13_a_post_with_a_body_and_no_media_type_gets_415() {
    let body = b"access_token=pqa_a";
    let bearer = (AUTHORIZATION.as_str(), "Bearer pqa_a");
    for headers in [&[][..], &[bearer]] {
        let response = send_body(&Method::POST, "/read", headers, body);
        assert_eq!(response.status(), 415);
        assert_eq!(json_body(&response)["error"], "invalid_request");
    }
    let response = send_body(&Method::POST, "/read", &[FORM], body);
    assert_eq!(response.status(), 200);
}

#[test]
fn oap_13_an_operation_with_an_access_token_reads_no_other_credential() {
    let nothing = json!({"token": null, "basic": false, "credential": false, "api_key": false});
    let jar = (
        COOKIE.as_str(),
        "__Host-pqauth.session=pqs_a; __Host-pqauth.device=pqd_a",
    );
    let basic = (AUTHORIZATION.as_str(), "Basic YTpi");
    let response = send(&Method::GET, "/read", &[jar, basic]);
    assert_eq!(json_body(&response), nothing);
    for token in ["pqs_a", "pqk_a"] {
        let header = format!("Bearer {token}");
        let headers = [jar, (AUTHORIZATION.as_str(), header.as_str())];
        let seen = json_body(&send(&Method::GET, "/read", &headers));
        assert_eq!(seen["token"], token);
        assert_eq!(seen["credential"], false);
        assert_eq!(seen["api_key"], false);
    }
    let two = (AUTHORIZATION.as_str(), "Bearer pqa_a");
    assert_eq!(send(&Method::GET, "/read", &[two, two]).status(), 400);
}

#[test]
fn oap_13_the_debug_form_of_the_caller_does_not_show_the_access_token() {
    let caller = pqauth_core::Caller {
        access_token: Some(pqauth_types::Secret::new(String::from("pqa_a"))),
        ..pqauth_core::Caller::default()
    };
    assert!(!format!("{caller:?}").contains("pqa_a"));
}
