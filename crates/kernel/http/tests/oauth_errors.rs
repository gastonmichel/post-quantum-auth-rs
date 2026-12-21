//! A route that declares the OAuth error form: the form of each error, also of the errors before
//! the operation, and the header `Authorization: Basic` (API-3, API-4, OAP-12).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use core::time::Duration;
use std::sync::Arc;

use http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, ORIGIN, RETRY_AFTER, SET_COOKIE,
    WWW_AUTHENTICATE,
};
use http::{Method, Request, Response};
use pqauth_codec::origin::TrustedOrigins;
use pqauth_core::contracts::Contracts;
use pqauth_core::feature::{Feature, FeatureId, RawInput, RawReply};
use pqauth_core::limits::{Limit, RateLimits};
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

operation!(Token = "test.token");
operation!(Plain = "test.plain");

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
        rate_class: RateClass::Token,
        browser_only: false,
        describe,
    }
}

static ROUTES: [Route; 2] = [
    route("/token", Token::ID, || {
        OperationDoc::of::<Token>("Token.", &[]).oauth_errors()
    }),
    route("/plain", Plain::ID, || {
        OperationDoc::of::<Plain>("Plain.", &[])
    }),
];

/// A feature that gives what it sees of the caller, or the error that the form names.
struct Echo;

impl Feature for Echo {
    fn id(&self) -> FeatureId {
        FeatureId::OAuthClient
    }

    fn routes(&self) -> &'static [Route] {
        &ROUTES
    }

    fn contracts(&self, _reg: &mut Contracts) {}

    fn accepts_each_site(&self, _op: OperationId) -> bool {
        true
    }

    fn call<'a>(
        &'a self,
        cx: &'a Cx<'a>,
        _op: OperationId,
        input: RawInput<'a>,
    ) -> BoxFuture<'a, Result<RawReply, AuthError>> {
        let caller = cx.caller();
        let basic = caller.client_credentials.as_ref();
        let body = json!({
            "basic": basic.map(|basic| basic.expose_secret().clone()),
            "credential": caller.credential.is_some(),
            "api_key": caller.api_key.is_some(),
            "device": caller.known_device.is_some(),
        });
        let error = serde_json::from_slice::<Value>(input.body).unwrap()["error"]
            .as_str()
            .map(error);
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

fn error(name: &str) -> AuthError {
    for (known, error) in OAUTH_ERRORS {
        if name == known {
            return error.into();
        }
    }
    let code = ErrorCode::ALL.iter().find(|code| code.as_str() == name);
    AuthError::new(*code.unwrap()).with_source("a value of the request")
}

const OAUTH_ERRORS: [(&str, OAuthError); 8] = [
    ("invalid_request", OAuthError::InvalidRequest),
    ("invalid_client", OAuthError::InvalidClient),
    ("invalid_grant", OAuthError::InvalidGrant),
    ("unauthorized_client", OAuthError::UnauthorizedClient),
    ("unsupported_grant_type", OAuthError::UnsupportedGrantType),
    ("invalid_scope", OAuthError::InvalidScope),
    ("invalid_target", OAuthError::InvalidTarget),
    ("unsupported_token_type", OAuthError::UnsupportedTokenType),
];

const FORM: (&str, &str) = ("content-type", "application/x-www-form-urlencoded");

fn service(limit: u64) -> AuthService {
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
        .rate_limits(RateLimits {
            token: Limit::new(limit, Duration::from_mins(1)),
            ..RateLimits::default()
        })
        .feature(Echo)
        .build()
        .unwrap();
    AuthService::builder(auth)
        .client_address(ClientAddressSource::Socket)
        .bearer_transport(TrustedOrigins::default())
        .build()
        .unwrap()
}

fn send(
    service: &AuthService,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> Response<Buffered> {
    let mut request = Request::builder().method(Method::POST).uri(path);
    for (name, value) in headers {
        request = request.header(*name, value.as_bytes());
    }
    let body = Buffered::from(body.as_bytes().to_vec());
    let mut request = request.body(body).unwrap();
    let address = PeerAddress("192.0.2.10".parse().unwrap());
    request.extensions_mut().insert(address);
    now_or_never(service.handle(request)).unwrap()
}

fn json_body(response: &Response<Buffered>) -> Value {
    serde_json::from_slice(response.body().bytes()).unwrap()
}

/// The response must have exactly the OAuth form. Gives the status and the code.
fn oauth(response: &Response<Buffered>) -> (u16, String) {
    let body = json_body(response);
    let fields: Vec<&String> = body.as_object().unwrap().keys().collect();
    assert_eq!(fields, ["error", "error_description"], "{body}");
    // RFC 6749, section 5.2: the characters of a description.
    let description = body["error_description"].as_str().unwrap();
    let permitted = |byte: u8| matches!(byte, b' '..=b'~') && byte != b'"' && byte != b'\\';
    assert!(
        !description.is_empty() && description.bytes().all(permitted),
        "{body}"
    );
    assert!(!description.contains("a value of the request"), "{body}");
    assert_eq!(response.headers()[CONTENT_TYPE], "application/json");
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    assert!(response.headers().contains_key("x-request-id"));
    let code = body["error"].as_str().unwrap().to_owned();
    (response.status().as_u16(), code)
}

fn is_problem(response: &Response<Buffered>) -> bool {
    response.headers()[CONTENT_TYPE] == "application/problem+json"
}

#[test]
fn oap_12_each_oauth_error_has_its_code_and_its_status() {
    let service = service(100);
    for (name, _) in OAUTH_ERRORS {
        let response = send(&service, "/token", &[FORM], &format!("error={name}"));
        let status = if name == "invalid_client" { 401 } else { 400 };
        assert_eq!(oauth(&response), (status, name.to_owned()));
        assert!(!response.headers().contains_key(WWW_AUTHENTICATE), "{name}");
    }
}

#[test]
fn oap_12_each_other_error_of_the_operation_has_an_oauth_code() {
    let service = service(1_000);
    for code in ErrorCode::ALL {
        let body = format!("error={code}");
        let expected = match code {
            ErrorCode::MalformedRequest | ErrorCode::ValidationFailed => (400, "invalid_request"),
            ErrorCode::RateLimited => (429, "temporarily_unavailable"),
            ErrorCode::Unavailable | ErrorCode::HookUnavailable => (503, "temporarily_unavailable"),
            _ => (500, "server_error"),
        };
        let response = send(&service, "/token", &[FORM], &body);
        assert_eq!(
            oauth(&response),
            (expected.0, expected.1.to_owned()),
            "{code}"
        );
        // The other operations keep the problem document.
        let plain = send(&service, "/plain", &[FORM], &body);
        assert!(is_problem(&plain), "{code}");
        assert_eq!(json_body(&plain)["code"], code.as_str());
    }
}

#[test]
fn oap_12_the_errors_before_the_operation_have_the_oauth_form() {
    let service = service(3);
    let wrong_type = [("content-type", "application/json")];
    let invalid = |status| (status, String::from("invalid_request"));
    let response = send(&service, "/token", &wrong_type, "{}");
    assert_eq!(oauth(&response), invalid(415));
    let large = "a".repeat(service.body_limit() + 1);
    let response = send(&service, "/token", &[FORM], &large);
    assert_eq!(oauth(&response), invalid(413));
    let binary = [FORM, ("x-pqauth-challenge", "\u{e9}")];
    let response = send(&service, "/token", &binary, "");
    assert_eq!(oauth(&response), invalid(400));
    for _ in 0..2 {
        assert_eq!(send(&service, "/token", &[FORM], "").status(), 200);
    }
    let response = send(&service, "/token", &[FORM], "");
    let limited = (429, String::from("temporarily_unavailable"));
    assert_eq!(oauth(&response), limited);
    assert!(response.headers().contains_key(RETRY_AFTER));
    assert!(is_problem(&send(&service, "/plain", &wrong_type, "{}")));
}

#[test]
fn oap_12_only_an_oauth_route_gets_the_basic_credentials() {
    let service = service(100);
    for header in ["Basic YTpi", "basic YTpi", "BASIC  YTpi "] {
        let headers = [FORM, (AUTHORIZATION.as_str(), header)];
        let seen = json_body(&send(&service, "/token", &headers, ""));
        assert_eq!(seen["basic"], "YTpi", "{header}");
        let seen = json_body(&send(&service, "/plain", &headers, ""));
        assert_eq!(seen["basic"], Value::Null, "{header}");
    }
}

#[test]
fn oap_12_an_oauth_route_reads_no_cookie_no_session_and_no_key() {
    let service = service(100);
    let jars = [
        "__Host-pqauth.session=pqs_a; __Host-pqauth.device=pqd_a",
        "__Host-pqauth.session=a; __Host-pqauth.session=b",
        "this is not; a = cookie\"",
    ];
    let nothing = json!({"basic": null, "credential": false, "api_key": false, "device": false});
    for jar in jars {
        let headers = [
            FORM,
            (COOKIE.as_str(), jar),
            (ORIGIN.as_str(), "https://client.example"),
            ("sec-fetch-site", "cross-site"),
        ];
        let response = send(&service, "/token", &headers, "");
        assert_eq!(json_body(&response), nothing, "{jar}");
        assert!(!response.headers().contains_key(SET_COOKIE), "{jar}");
    }
    for credential in ["Bearer pqs_a", "Bearer pqk_a", "Digest a"] {
        let headers = [FORM, (AUTHORIZATION.as_str(), credential)];
        let response = send(&service, "/token", &headers, "");
        assert_eq!(json_body(&response), nothing, "{credential}");
    }
    // The scheme alone is an attempt to authenticate. Thus the operation gets an empty value.
    let headers = [FORM, (AUTHORIZATION.as_str(), "Basic")];
    let response = send(&service, "/token", &headers, "");
    assert_eq!(json_body(&response)["basic"], "");
}

#[test]
fn oap_12_two_authorization_headers_are_an_invalid_request() {
    let service = service(100);
    let basic = (AUTHORIZATION.as_str(), "Basic YTpi");
    for other in ["Basic YTpi", "Bearer pqs_a"] {
        let headers = [FORM, basic, (AUTHORIZATION.as_str(), other)];
        let response = send(&service, "/token", &headers, "");
        assert_eq!(oauth(&response), (400, String::from("invalid_request")));
    }
}

#[test]
fn oap_12_adp_1_an_authorization_value_with_a_comma_is_an_invalid_request_for_each_scheme() {
    let service = service(100);
    let invalid = (400, String::from("invalid_request"));
    for (first, second) in [
        ("Basic YTpi", "Basic YTpi"),
        ("Basic YTpi", "Bearer pqs_a"),
        ("Bearer pqs_a", "Basic YTpi"),
        ("", "Basic YTpi"),
        ("Basic YTpi", ""),
        // The route does not support the scheme.
        ("Digest a=\"b\"", "c=\"d\""),
        ("Negotiate", "Digest a"),
    ] {
        // The Workers runtime joins two fields in this way.
        let joined = format!("{first}, {second}");
        let name = AUTHORIZATION.as_str();
        for headers in [
            &[FORM, (name, first), (name, second)][..],
            &[FORM, (name, &joined)],
        ] {
            let response = send(&service, "/token", headers, "");
            assert_eq!(response.status(), 400, "{headers:?}");
            assert_eq!(oauth(&response), invalid);
            assert!(!response.headers().contains_key(WWW_AUTHENTICATE));
        }
    }
}

#[test]
fn oap_12_invalid_client_asks_for_basic_if_the_client_used_the_header() {
    let service = service(100);
    let headers = [FORM, (AUTHORIZATION.as_str(), "Basic YTpi")];
    let response = send(&service, "/token", &headers, "error=invalid_client");
    assert_eq!(oauth(&response).0, 401);
    assert_eq!(
        response.headers()[WWW_AUTHENTICATE],
        "Basic realm=\"pqauth\""
    );
    let response = send(&service, "/token", &headers, "error=invalid_grant");
    assert!(!response.headers().contains_key(WWW_AUTHENTICATE));
}

#[test]
fn oap_12_the_debug_form_of_the_caller_does_not_show_the_credentials() {
    let caller = pqauth_core::Caller {
        client_credentials: Some(pqauth_types::Secret::new(String::from("YTpi"))),
        ..pqauth_core::Caller::default()
    };
    assert!(!format!("{caller:?}").contains("YTpi"));
}

#[test]
fn oap_12_an_error_of_an_adapter_has_the_form_of_the_route() {
    let service = service(100);
    let parts = |path: &str| {
        let request = Request::builder().method(Method::POST).uri(path);
        request.body(()).unwrap().into_parts().0
    };
    let token = parts("/token");
    let invalid = |status| (status, String::from("invalid_request"));
    assert_eq!(oauth(&service.body_too_large(&token)), invalid(413));
    let error = AuthError::new(ErrorCode::MalformedRequest);
    assert_eq!(oauth(&service.problem(&token, &error)), invalid(400));
    // An outer layer sees the prefix of the router.
    let nested = parts("/auth/token");
    assert_eq!(oauth(&service.body_too_large(&nested)), invalid(413));
    for path in ["/plain", "/unknown", "/token/a", "/atoken"] {
        assert!(is_problem(&service.body_too_large(&parts(path))), "{path}");
        assert!(is_problem(&service.problem(&parts(path), &error)), "{path}");
    }
}

#[test]
fn adp_3_oap_12_the_problem_of_an_application_route_never_has_the_oauth_form() {
    let service = service(100);
    let error = AuthError::new(ErrorCode::Unauthenticated);
    for path in ["/token", "/auth/token", "/api/token", "/plain"] {
        let request = Request::builder().method(Method::POST).uri(path);
        let parts = request.body(()).unwrap().into_parts().0;
        let response = service.application_problem(&parts, &error);
        assert_eq!(response.status(), 401, "{path}");
        assert!(is_problem(&response), "{path}");
    }
}

#[test]
fn adp_1_oap_12_an_error_of_an_adapter_for_a_path_with_a_dot_segment_is_a_problem() {
    let service = service(100);
    let error = AuthError::new(ErrorCode::MalformedRequest);
    for path in [
        "/auth/../token",
        "/auth/./token",
        "/auth/%2e%2E/token",
        "/auth/.%2e/token",
        "/../token",
    ] {
        let request = Request::builder().method(Method::POST).uri(path);
        let parts = request.body(()).unwrap().into_parts().0;
        assert!(is_problem(&service.body_too_large(&parts)), "{path}");
        assert!(is_problem(&service.problem(&parts, &error)), "{path}");
    }
}
