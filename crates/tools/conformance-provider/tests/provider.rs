//! The test provider application, with the memory store and the fake ports (QA-11, QA-16).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use core::net::{Ipv4Addr, SocketAddr};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use pqauth_conformance_provider::{Provider, Settings, start};
use pqauth_testkit::{TestPorts, fixtures, now_or_never};
use serde_json::{Value, json};
use tower_service::Service as _;

const BASE: &str = fixtures::BASE_URL;
const CALLBACK: &str = "https://localhost:9443/test/a/pqauth/callback";

fn settings() -> Settings {
    Settings {
        callback: CALLBACK.to_owned(),
        email: "user@example.com".to_owned(),
        password: "a long password of the test user".to_owned(),
    }
}

fn started() -> (Provider, TestPorts) {
    let ports = TestPorts::new();
    let settings = settings();
    let started = start(&settings, pqauth_testkit::builder(&ports).unwrap());
    (now_or_never(started).unwrap().unwrap(), ports)
}

fn provider() -> Provider {
    started().0
}

/// Sends a request as the browser of the suite, and gives the status, the headers and the body.
fn send(
    router: &Router,
    method: &Method,
    path: &str,
    cookies: &str,
    body: Option<&Value>,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let mut request = Request::builder().method(method).uri(path);
    // A browser sends no such header with the navigation to a page.
    if *method == Method::POST {
        request = request
            .header(header::ORIGIN, BASE)
            .header(header::CONTENT_TYPE, "application/json");
    }
    if !cookies.is_empty() {
        request = request.header(header::COOKIE, cookies);
    }
    let body = body.map_or_else(Body::empty, |body| Body::from(body.to_string()));
    let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 50_000));
    let request = request.extension(ConnectInfo(peer)).body(body).unwrap();
    let response = now_or_never(router.clone().call(request)).unwrap().unwrap();
    let (parts, body) = response.into_parts();
    let bytes = now_or_never(to_bytes(body, 1 << 20)).unwrap().unwrap();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    (parts.status, parts.headers, text)
}

/// Gives the `name=value` part of each cookie of an answer.
fn cookies(headers: &axum::http::HeaderMap) -> String {
    let values = headers.get_all(header::SET_COOKIE).iter();
    let pairs = values.map(|value| value.to_str().unwrap().split(';').next().unwrap());
    pairs.collect::<Vec<_>>().join("; ")
}

#[test]
fn qa_16_the_provider_has_the_three_clients_of_the_test_plan() {
    let provider = provider();
    let names = ["client", "client_secret_post", "client2"];
    assert_eq!(provider.clients.as_object().unwrap().len(), names.len());
    for name in names {
        let client = &provider.clients[name];
        assert!(!client["client_id"].as_str().unwrap().is_empty(), "{name}");
        let secret = client["client_secret"].as_str().unwrap();
        assert!(secret.starts_with("pqo_"), "{name}");
    }
}

#[test]
fn oap_13_the_issuer_of_the_provider_is_the_address_of_the_proxy() {
    let (status, _, body) = send(
        &provider().router,
        &Method::GET,
        "/auth/.well-known/openid-configuration",
        "",
        None,
    );
    assert_eq!(status, StatusCode::OK, "{body}");
    let document: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(document["issuer"], json!(format!("{BASE}/auth")));
}

#[test]
fn tok_2_the_key_set_has_a_key_before_the_first_token() {
    let path = "/auth/.well-known/jwks.json";
    let (status, _, body) = send(&provider().router, &Method::GET, path, "", None);
    assert_eq!(status, StatusCode::OK, "{body}");
    let set: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(set["keys"].as_array().unwrap().len(), 1);
}

#[test]
fn oap_1_the_provider_refuses_a_request_of_the_suite_without_pkce() {
    let provider = provider();
    let id = provider.clients["client"]["client_id"].as_str().unwrap();
    let path = format!(
        "/auth/oauth2/authorize?client_id={id}&redirect_uri={CALLBACK}&response_type=code&scope=openid"
    );
    let (status, headers, _) = send(&provider.router, &Method::GET, &path, "", None);
    assert_eq!(status, StatusCode::SEE_OTHER);
    let location = headers[header::LOCATION].to_str().unwrap();
    assert!(location.starts_with(CALLBACK), "{location}");
    assert!(location.contains("error=invalid_request"), "{location}");
}

#[test]
fn oap_7_the_test_user_signs_in_and_gets_a_code_after_the_consent() {
    let (provider, ports) = started();
    let router = &provider.router;
    let id = provider.clients["client"]["client_id"].as_str().unwrap();
    let challenge = "A".repeat(43);
    let path = format!(
        "/auth/oauth2/authorize?client_id={id}&redirect_uri={CALLBACK}&response_type=code\
         &scope=openid%20profile%20email&code_challenge={challenge}&code_challenge_method=S256"
    );
    let (_, headers, _) = send(router, &Method::GET, &path, "", None);
    let location = headers[header::LOCATION].to_str().unwrap().to_owned();
    let page = location.strip_prefix(BASE).unwrap();
    assert!(page.starts_with("/authorize?request_id="), "{page}");
    let flow = cookies(&headers);
    let request = page.split_once('=').unwrap().1;
    let route = |step: &str| format!("/auth/v1/oauth/requests/{request}/{step}");

    let (_, _, body) = send(
        router,
        &Method::POST,
        &route("continue"),
        &flow,
        Some(&json!({})),
    );
    assert_eq!(status_of(&body), "sign_in_required");

    let user = settings();
    let input = json!({"email": user.email, "password": user.password});
    let path = "/auth/v1/sign-in/password";
    let (status, headers, body) = send(router, &Method::POST, path, &flow, Some(&input));
    assert_eq!(status, StatusCode::OK, "{body}");
    // SES-10: the browser is unknown. Thus the page opens the link of the mail.
    assert_eq!(status_of(&body), "challenge_required");
    let answer: Value = serde_json::from_str(&body).unwrap();
    let challenge = answer["challenge"]["id"].as_str().unwrap();
    let browser = format!("{flow}; {}", cookies(&headers));
    let (_, _, body) = send(router, &Method::GET, "/mail", "", None);
    assert_eq!(body, "null");
    ports.spawner.run_until_idle();
    let (_, _, body) = send(router, &Method::GET, "/mail", "", None);
    let link: Value = serde_json::from_str(&body).unwrap();
    let token = link.as_str().unwrap().split_once("&token=").unwrap().1;
    let input = json!({"method": "device_confirmation", "token": token});
    let path = format!("/auth/v1/challenges/{challenge}/verify");
    let (status, headers, body) = send(router, &Method::POST, &path, &browser, Some(&input));
    assert_eq!(status, StatusCode::OK, "{body}");
    let session = format!("{flow}; {}", cookies(&headers));
    // Each read takes the link away.
    assert_eq!(send(router, &Method::GET, "/mail", "", None).2, "null");

    let (_, _, body) = send(
        router,
        &Method::POST,
        &route("continue"),
        &session,
        Some(&json!({})),
    );
    assert_eq!(status_of(&body), "consent_required");

    let approve = json!({"approve": true});
    let decision = route("decision");
    let (_, _, body) = send(router, &Method::POST, &decision, &session, Some(&approve));
    assert_eq!(status_of(&body), "redirect");
    let answer: Value = serde_json::from_str(&body).unwrap();
    let target = answer["redirect_to"].as_str().unwrap();
    assert!(target.starts_with(CALLBACK), "{target}");
    assert!(target.contains("code="), "{target}");
}

fn status_of(body: &str) -> String {
    let answer: Value = serde_json::from_str(body).unwrap();
    answer["status"].as_str().unwrap_or(body).to_owned()
}

#[test]
fn oap_7_each_page_of_the_application_is_html_and_no_different_path_has_a_page() {
    let provider = provider();
    for path in [
        "/authorize?request_id=1",
        "/sign-in?request_id=1",
        "/consent?request_id=1",
    ] {
        let (status, headers, body) = send(&provider.router, &Method::GET, path, "", None);
        assert_eq!(status, StatusCode::OK, "{path}");
        let kind = headers[header::CONTENT_TYPE].to_str().unwrap();
        assert_eq!(kind, "text/html; charset=utf-8", "{path}");
        assert!(body.contains("<script"), "{path}");
    }
    let (status, _, _) = send(&provider.router, &Method::GET, "/other", "", None);
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[test]
fn qa_16_the_debug_form_of_the_settings_shows_no_password() {
    let settings = settings();
    assert!(!format!("{settings:?}").contains(&settings.password));
}

/// The scenarios of all the adapters have no OAuth provider. Thus this test is for axum, and the
/// test Worker has the same test for the Workers adapter.
#[test]
fn oap_12_adp_1_axum_gives_invalid_request_for_two_and_for_one_joined_authorization_field() {
    let provider = provider();
    let client = &provider.clients["client_secret_post"];
    let text = |name: &str| client[name].as_str().unwrap();
    // The form authenticates the client. The token is unknown.
    let (id, secret) = (text("client_id"), text("client_secret"));
    let form = format!("client_id={id}&client_secret={secret}&token=x");
    let answer = |fields: &[&str]| {
        let mut request = Request::post("/auth/oauth2/introspect")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        for field in fields {
            request = request.header(header::AUTHORIZATION, *field);
        }
        let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 50_000));
        let request = request.extension(ConnectInfo(peer));
        let request = request.body(Body::from(form.clone())).unwrap();
        let response = now_or_never(provider.router.clone().call(request));
        let (parts, body) = response.unwrap().unwrap().into_parts();
        let bytes = now_or_never(to_bytes(body, 1 << 20)).unwrap().unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        (parts.status.as_u16(), body)
    };
    assert_eq!(answer(&[]), (200, json!({"active": false})));
    for fields in [
        &["Bearer pqa_a", "Basic YTpi"][..],
        &["Bearer pqa_a, Basic YTpi"],
    ] {
        let (status, body) = answer(fields);
        assert_eq!(status, 400, "{fields:?}: {body}");
        assert_eq!(body["error"], "invalid_request", "{fields:?}");
    }
}
