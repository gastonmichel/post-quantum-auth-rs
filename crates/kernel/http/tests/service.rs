//! The rules of the service that apply to each route: problems, transports, cross-site
//! checks, rate limits, body limits, input sources and configuration
//! (ADP-1, ADP-8, API-1, API-2, API-3, API-4, API-5, ARC-7).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use http::header::{AUTHORIZATION, CONTENT_TYPE, ORIGIN};
use http::{HeaderValue, Method, Request};
use pqauth_codec::origin::{Origin, TrustedOrigins};
use pqauth_http::{AuthService, Buffered, ClientAddressSource, HttpConfigError, TrustedProxies};
use pqauth_testkit::now_or_never;
use serde_json::{Value, json};
use world::{
    Browser, GOOD_CODE, TestFeature, World, json, plain, problem, set_cookie, sign_in_body, text,
};

const SESSION: &str = "__Host-pqauth.session";

fn expect_problem(response: &http::Response<Buffered>, status: u16, code: &str) {
    assert_eq!(
        problem(response),
        (status, code.to_owned()),
        "{}",
        text(response)
    );
}

// API-3, API-2

#[test]
fn api_3_an_unknown_route_is_a_not_found_problem_with_the_request_id() {
    let world = World::new();
    let response = world.send(plain(Method::GET, "/v1/unknown", ""));
    expect_problem(&response, 404, "not_found");
    let body = json(&response);
    assert_eq!(body["type"], "https://app.example/problems/not_found");
    assert_eq!(
        body["request_id"],
        response.headers()["x-request-id"].to_str().unwrap()
    );
    assert!(body["request_id"].as_str().unwrap().starts_with("req_"));
}

#[test]
fn api_3_a_known_path_with_a_different_method_is_405_with_allow() {
    let world = World::new();
    for (method, path, allow) in [
        (Method::PUT, "/v1/session", "GET, DELETE"),
        (Method::OPTIONS, "/v1/session", "GET, DELETE"),
        (Method::GET, "/v1/reauthenticate", "POST"),
        (Method::POST, "/v1/sessions/abc", "DELETE"),
        (Method::DELETE, "/v1/test/form", "POST"),
    ] {
        let response = world.send(plain(method.clone(), path, "{}"));
        expect_problem(&response, 405, "not_found");
        assert_eq!(response.headers()["allow"], allow, "{method} {path}");
        assert_eq!(
            json(&response)["type"],
            "https://app.example/problems/not_found"
        );
    }
}

#[test]
fn api_2_the_service_uses_the_request_id_of_the_request_again() {
    let world = World::new();
    let mut request = plain(Method::GET, "/v1/session", "");
    request
        .headers_mut()
        .insert("x-request-id", "abc-123".parse().unwrap());
    let response = world.send(request);
    assert_eq!(response.headers()["x-request-id"], "abc-123");
    assert_eq!(response.headers()["cache-control"], "no-store");
}

#[test]
fn api_3_the_base_of_the_problem_type_is_configurable() {
    let world = World::with(TestFeature { two_factor: false }, |builder| {
        builder.problem_base("https://docs.example/errors/")
    });
    let response = world.send(plain(Method::GET, "/v1/unknown", ""));
    assert_eq!(
        json(&response)["type"],
        "https://docs.example/errors/not_found"
    );
}

#[test]
fn api_3_a_body_that_is_not_json_is_malformed_and_json_of_a_different_shape_fails_validation() {
    let world = World::new();
    let mut browser = world.signed_in(world.user(1));
    let response = browser.send(&world, Method::POST, "/v1/sessions/revoke", "{");
    expect_problem(&response, 400, "malformed_request");
    let response = browser.send(
        &world,
        Method::POST,
        "/v1/sessions/revoke",
        r#"{"keep_current":"yes"}"#,
    );
    expect_problem(&response, 422, "validation_failed");
}

// API-1

#[test]
fn api_1_the_routes_are_relative_to_the_mount_point() {
    let world = World::with(TestFeature { two_factor: false }, |builder| {
        builder.mount("/auth")
    });
    let response = world.send(plain(Method::GET, "/auth/v1/session", ""));
    assert_eq!(response.status(), 200);
    let response = world.send(plain(Method::GET, "/v1/session", ""));
    expect_problem(&response, 404, "not_found");
}

#[test]
fn oap_13_the_path_of_rfc_8414_at_the_root_of_the_host_does_not_have_the_mount_point() {
    let world = World::with(TestFeature { two_factor: false }, |builder| {
        builder.mount("/api/auth")
    });
    let path = "/.well-known/oauth-authorization-server/api/auth";
    let response = world.send(plain(Method::GET, path, ""));
    assert_eq!(response.status(), 200);
    assert_eq!(text(&response), r#"{"issuer":"api/auth"}"#);
    for path in [
        "/.well-known/oauth-authorization-server",
        "/.well-known/oauth-authorization-server/",
        "/.well-known/openid-configuration/api/auth",
    ] {
        let response = world.send(plain(Method::GET, path, ""));
        expect_problem(&response, 404, "not_found");
    }
}

#[test]
fn oap_13_the_path_of_rfc_8414_operates_with_a_mount_point_at_its_start() {
    for mount in [
        "/.well-known",
        "/.well-known/oauth-authorization-server/.well-known",
    ] {
        let world = World::with(TestFeature { two_factor: false }, |builder| {
            builder.mount(mount)
        });
        let path = format!("/.well-known/oauth-authorization-server{mount}");
        let response = world.send(plain(Method::GET, &path, ""));
        assert_eq!(response.status(), 200, "{path}");
        let expected = format!(r#"{{"issuer":"{}"}}"#, &mount[1..]);
        assert_eq!(text(&response), expected);
        // Each other path below the mount point has the same result as before.
        let path = format!("{mount}/v1/session");
        let response = world.send(plain(Method::GET, &path, ""));
        assert_eq!(response.status(), 200, "{path}");
    }
}

#[test]
fn oap_15_the_paths_of_rfc_9728_at_the_root_of_the_host_do_not_have_the_mount_point() {
    const PATH: &str = "/.well-known/oauth-protected-resource";
    for mount in [
        "",
        "/auth",
        "/.well-known",
        "/.well-known/oauth-protected-resource/v1",
    ] {
        // Each request has its own world. Thus the rate limit has no effect.
        let get = |path: &str| {
            let world = World::with(TestFeature { two_factor: false }, |builder| {
                builder.mount(mount)
            });
            world.send(plain(Method::GET, path, ""))
        };
        assert_eq!(text(&get(PATH)), "{}", "{mount}");
        // The path of the resource is not the mount point.
        for end in ["mcp", "mcp/", "/mcp", "auth/mcp", "a%2Fb"] {
            let response = get(&format!("{PATH}/{end}"));
            assert_eq!(text(&response), format!(r#"{{"resource":"{end}"}}"#));
        }
        for end in ["/", "x", "x/mcp"] {
            expect_problem(&get(&format!("{PATH}{end}")), 404, "not_found");
        }
        // Each path below the mount point has the same result as before.
        let response = get(&format!("{mount}/v1/session"));
        assert!(text(&response).contains("session"), "{mount}");
        assert!(!text(&response).contains("resource"), "{mount}");
    }
}

#[test]
fn api_9_oap_13_the_health_route_and_the_path_of_rfc_8414_operate_together() {
    let root = "/.well-known/oauth-authorization-server";
    for mount in ["/auth", "/.well-known/oauth-authorization-server/v1"] {
        let world = World::with(TestFeature { two_factor: false }, |builder| {
            builder.mount(mount)
        });
        let response = world.send(plain(Method::GET, &format!("{mount}/v1/health"), ""));
        assert_eq!(text(&response), r#"{"status":"ok"}"#, "{mount}");
        let response = world.send(plain(Method::GET, &format!("{root}{mount}"), ""));
        let expected = format!(r#"{{"issuer":"{}"}}"#, &mount[1..]);
        assert_eq!(text(&response), expected);
    }
    // The liveness route is only below the mount point.
    let world = World::with(TestFeature { two_factor: false }, |builder| {
        builder.mount("/auth")
    });
    let response = world.send(plain(Method::GET, "/v1/health", ""));
    expect_problem(&response, 404, "not_found");
}

#[test]
fn adp_1_a_path_with_a_dot_segment_is_not_a_route() {
    let world = World::with(TestFeature { two_factor: false }, |builder| {
        builder.mount("/auth")
    });
    for dots in [
        ".", "%2e", "%2E", "..", ".%2e", ".%2E", "%2e.", "%2E.", "%2e%2e", "%2E%2E", "%2e%2E",
    ] {
        for path in [
            // The position of a literal segment, and of a segment that is not in the pattern.
            "/auth/{}/v1/devices",
            "/auth/v1/{}/devices",
            "/auth/v1/{}",
            "/auth/v1/devices/{}/",
            "/auth/{}",
            // The position of a parameter.
            "/auth/v1/devices/{}",
            "/auth/v1/sessions/{}",
            "/auth/v1/challenges/{}/verify",
            // The position of a wildcard, below the mount point and at the root of the host.
            "/auth/.well-known/oauth-authorization-server/{}",
            "/.well-known/oauth-authorization-server/{}",
            "/.well-known/oauth-protected-resource/{}",
            "/.well-known/oauth-protected-resource/{}/",
            "/.well-known/oauth-protected-resource/{}/mcp",
            "/.well-known/oauth-protected-resource/mcp/{}",
            "/.well-known/oauth-protected-resource/a/{}/mcp/",
        ] {
            let path = path.replace("{}", dots);
            for method in [Method::GET, Method::POST, Method::DELETE] {
                let response = world.send(plain(method.clone(), &path, "{}"));
                let expected = (404, String::from("not_found"));
                assert_eq!(problem(&response), expected, "{method} {path}");
                assert!(!response.headers().contains_key("allow"), "{path}");
            }
        }
    }
}

#[test]
fn adp_1_a_dot_in_a_longer_segment_is_not_a_dot_segment() {
    for end in [
        "v1/file.txt",
        ".hidden",
        "a..",
        "...",
        "%2e%2e%2e",
        "%2ea",
        "%252e",
        "a%2F..",
    ] {
        let world = World::new();
        let path = format!("/.well-known/oauth-protected-resource/{end}");
        let response = world.send(plain(Method::GET, &path, ""));
        assert_eq!(text(&response), format!(r#"{{"resource":"{end}"}}"#));
        // A path parameter: the route knows the path, and it has a different method.
        let path = format!("/v1/devices/{}", end.replace('/', "%2F"));
        let response = world.send(plain(Method::GET, &path, ""));
        assert_eq!(response.status(), 405, "{path}");
    }
    // The query is not a part of the path.
    let response = World::new().send(plain(Method::GET, "/v1/session?next=/../a", ""));
    assert_eq!(response.status(), 200);
}

#[test]
fn api_1_a_mount_point_with_an_incorrect_form_is_a_configuration_error() {
    let world = World::new();
    for mount in ["auth", "/auth/"] {
        let error = AuthService::builder(world.auth.clone())
            .client_address(ClientAddressSource::Socket)
            .mount(mount)
            .build()
            .unwrap_err();
        assert_eq!(error, HttpConfigError::MalformedMount, "{mount}");
    }
}

// API-5

fn cross_site(world: &World, browser: &Browser, origin: &str, site: Option<&str>) -> u16 {
    let mut request = browser.request(Method::DELETE, "/v1/session", "");
    request
        .headers_mut()
        .insert(ORIGIN, origin.parse().unwrap());
    match site {
        Some(site) => {
            request
                .headers_mut()
                .insert("sec-fetch-site", site.parse().unwrap());
        }
        None => {
            request.headers_mut().remove("sec-fetch-site");
        }
    }
    let response = world.send(request);
    if response.status() == 403 {
        expect_problem(&response, 403, "origin_not_allowed");
    }
    response.status().as_u16()
}

#[test]
fn api_5_an_unsafe_request_from_another_site_with_a_cookie_is_refused() {
    let world = World::new();
    let browser = world.signed_in(world.user(1));
    assert_eq!(
        cross_site(&world, &browser, "https://evil.example", Some("cross-site")),
        403
    );
    assert_eq!(
        cross_site(&world, &browser, "https://evil.example", None),
        403
    );
    let response = world.send(browser.request(Method::GET, "/v1/session", ""));
    assert_ne!(json(&response)["session"], serde_json::Value::Null);
}

#[test]
fn api_5_a_trusted_origin_on_a_different_site_passes() {
    let trusted = Origin::parse("https://admin.example").unwrap();
    let world = World::with(TestFeature { two_factor: false }, |builder| {
        builder.trusted_origins(TrustedOrigins::new([trusted]))
    });
    let browser = world.signed_in(world.user(1));
    assert_eq!(
        cross_site(
            &world,
            &browser,
            "https://admin.example",
            Some("cross-site")
        ),
        204
    );
}

#[test]
fn api_5_a_request_with_a_cookie_and_neither_header_is_refused() {
    let world = World::new();
    let browser = world.signed_in(world.user(1));
    let mut request = browser.request(Method::DELETE, "/v1/session", "");
    request.headers_mut().remove(ORIGIN);
    request.headers_mut().remove("sec-fetch-site");
    expect_problem(&world.send(request), 403, "origin_not_allowed");
}

#[test]
fn api_5_a_request_with_neither_header_and_no_cookie_passes() {
    let world = World::new();
    let user = world.user(1);
    let response = world.send(plain(Method::POST, "/v1/sign-in/test", &sign_in_body(user)));
    assert_eq!(response.status(), 200, "{}", text(&response));
}

#[test]
fn api_5_a_request_with_bearer_authentication_does_not_get_the_check() {
    let world = World::new();
    let token = bearer_sign_in(&world);
    let mut request = plain(Method::DELETE, "/v1/session", "");
    request
        .headers_mut()
        .insert(AUTHORIZATION, format!("Bearer {token}").parse().unwrap());
    request
        .headers_mut()
        .insert("sec-fetch-site", "cross-site".parse().unwrap());
    assert_eq!(world.send(request).status(), 204);
}

// API-4

fn bearer_sign_in(world: &World) -> String {
    let user = world.user(1);
    let body = format!(r#"{{"user":"{user}","token_transport":"body"}}"#);
    let response = world.send(plain(Method::POST, "/v1/sign-in/test", &body));
    assert_eq!(response.status(), 200, "{}", text(&response));
    assert!(set_cookie(&response, SESSION).is_none());
    let token = json(&response)["session_token"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(token.starts_with("pqs_"));
    token
}

#[test]
fn api_4_a_bearer_client_gets_the_token_in_the_body_and_sends_it_in_the_header() {
    let world = World::new();
    let token = bearer_sign_in(&world);
    let mut request = plain(Method::GET, "/v1/session", "");
    request
        .headers_mut()
        .insert(AUTHORIZATION, format!("Bearer {token}").parse().unwrap());
    let response = world.send(request);
    assert_eq!(json(&response)["user"]["id"], world::fixtures_user(1));
}

#[test]
fn api_10_the_binding_puts_no_session_token_in_the_body_of_an_operation_that_does_not_declare_it() {
    let world = World::new();
    let user = world.user(1);
    let body = format!(r#"{{"user":"{user}","token_transport":"body"}}"#);
    let response = world.send(plain(Method::POST, "/v1/sign-in/undeclared", &body));
    expect_problem(&response, 500, "internal");
    assert!(!text(&response).contains("pqs_"));
}

#[test]
fn api_4_a_browser_never_gets_the_token_in_the_body() {
    let world = World::new();
    let user = world.user(1);
    let mut browser = Browser::default();
    let response = browser.send(
        &world,
        Method::POST,
        "/v1/sign-in/test",
        &sign_in_body(user),
    );
    assert!(json(&response).get("session_token").is_none());
    let cookie = set_cookie(&response, SESSION).unwrap();
    assert!(cookie.secure && cookie.http_only);
    assert_eq!(cookie.path.as_deref(), Some("/"));
}

#[test]
fn api_4_the_body_transport_is_refused_when_the_configuration_does_not_enable_it() {
    let world = World::local();
    let user = world.user(1);
    let body = format!(r#"{{"user":"{user}","token_transport":"body"}}"#);
    let response = world.send(plain(Method::POST, "/v1/sign-in/test", &body));
    expect_problem(&response, 422, "validation_failed");
    assert_eq!(json(&response)["errors"][0]["field"], "token_transport");
}

#[test]
fn api_4_the_body_transport_is_refused_for_a_browser_origin_that_is_not_permitted() {
    let world = World::new();
    let user = world.user(1);
    let body = format!(r#"{{"user":"{user}","token_transport":"body"}}"#);
    let mut request = plain(Method::POST, "/v1/sign-in/test", &body);
    request
        .headers_mut()
        .insert(ORIGIN, "https://app.example".parse().unwrap());
    expect_problem(&world.send(request), 403, "origin_not_allowed");
}

#[test]
fn api_7_a_bearer_client_gets_the_binding_in_the_body_and_sends_it_in_the_header() {
    let world = World::two_factor();
    let user = world.user(1);
    let body = format!(r#"{{"user":"{user}","token_transport":"body"}}"#);
    let response = world.send(plain(Method::POST, "/v1/sign-in/test", &body));
    let challenge = &json(&response)["challenge"];
    let binding = challenge["binding"].as_str().unwrap();
    let id = challenge["id"].as_str().unwrap();
    let body = format!(r#"{{"method":"totp","code":"{GOOD_CODE}","token_transport":"body"}}"#);
    let mut request = plain(Method::POST, &format!("/v1/challenges/{id}/verify"), &body);
    request
        .headers_mut()
        .insert("x-pqauth-challenge", binding.parse().unwrap());
    let response = world.send(request);
    assert_eq!(response.status(), 200, "{}", text(&response));
    assert!(
        json(&response)["session_token"]
            .as_str()
            .unwrap()
            .starts_with("pqs_")
    );
}

#[test]
fn api_4_on_plain_http_localhost_the_cookie_has_no_prefix() {
    let world = World::local();
    let user = world.user(1);
    let mut request = plain(Method::POST, "/v1/sign-in/test", &sign_in_body(user));
    request
        .headers_mut()
        .insert(ORIGIN, "http://localhost:3000".parse().unwrap());
    let response = world.send(request);
    let cookie = set_cookie(&response, "pqauth.session").unwrap();
    assert!(!cookie.secure);
    let mut request = plain(Method::GET, "/v1/session", "");
    request.headers_mut().insert(
        "cookie",
        format!("pqauth.session={}", cookie.value).parse().unwrap(),
    );
    assert_eq!(
        json(&world.send(request))["user"]["id"],
        world::fixtures_user(1)
    );
}

// ARC-7, ADP-8

#[test]
fn arc_7_the_limit_by_client_address_comes_before_the_parse_of_the_body() {
    let world = World::new();
    for _ in 0..5 {
        let response = world.send(plain(Method::POST, "/v1/sign-in/test", "{"));
        assert_eq!(response.status(), 422, "{}", text(&response));
    }
    let response = world.send(plain(Method::POST, "/v1/sign-in/test", "{"));
    expect_problem(&response, 429, "rate_limited");
    assert_eq!(response.headers()["retry-after"], "60");
}

#[test]
fn arc_7_a_request_with_no_client_address_is_refused_with_validation_failed() {
    let world = World::new();
    let request = plain(Method::GET, "/v1/session", "");
    let response = now_or_never(world.service.handle(request)).unwrap();
    expect_problem(&response, 400, "validation_failed");
}

#[test]
fn arc_7_the_service_with_no_client_address_source_is_a_configuration_error() {
    let world = World::new();
    let error = AuthService::builder(world.auth.clone())
        .build()
        .unwrap_err();
    assert_eq!(error, HttpConfigError::NoClientAddressSource);
}

#[test]
fn adp_8_the_service_reads_the_forwarding_header_of_a_trusted_proxy() {
    let proxies = TrustedProxies::new(["10.0.0.0/8"]).unwrap();
    let world = World::with(TestFeature { two_factor: false }, |builder| {
        builder.client_address(ClientAddressSource::Proxies(proxies))
    });
    let send = |forwarded: &str| {
        let mut request = plain(Method::POST, "/v1/sign-in/test", "{");
        request
            .headers_mut()
            .insert("x-forwarded-for", forwarded.parse().unwrap());
        request
            .extensions_mut()
            .insert(pqauth_http::PeerAddress("10.0.0.1".parse().unwrap()));
        world.send(request).status().as_u16()
    };
    for _ in 0..5 {
        assert_eq!(send("203.0.113.1"), 422);
    }
    assert_eq!(send("203.0.113.1"), 429);
    assert_eq!(send("203.0.113.2"), 422);
}

// ARC-7: the media type (decided on 2026-12-12)

/// Gives a `POST` request for `path` with `body` and the media type `media_type`, or with no media type.
fn post(path: &str, body: &str, media_type: Option<&str>) -> Request<Buffered> {
    let mut request = plain(Method::POST, path, body);
    request.headers_mut().remove(CONTENT_TYPE);
    if let Some(media_type) = media_type {
        request
            .headers_mut()
            .insert(CONTENT_TYPE, media_type.parse().unwrap());
    }
    request
}

#[test]
fn arc_7_a_post_with_no_media_type_is_refused_with_415() {
    let world = World::new();
    let body = sign_in_body(world.user(1));
    let response = world.send(post("/v1/sign-in/test", &body, None));
    expect_problem(&response, 415, "malformed_request");
}

#[test]
fn arc_7_a_post_with_a_different_media_type_is_refused_with_415() {
    let world = World::new();
    let body = sign_in_body(world.user(1));
    for media_type in [
        "text/plain",
        "application/x-www-form-urlencoded",
        "application/jsonx",
    ] {
        let response = world.send(post("/v1/sign-in/test", &body, Some(media_type)));
        expect_problem(&response, 415, "malformed_request");
    }
}

#[test]
fn arc_7_the_json_media_type_can_have_parameters() {
    let world = World::new();
    let body = sign_in_body(world.user(1));
    for media_type in [
        "application/json",
        "application/json; charset=utf-8",
        "Application/JSON;charset=UTF-8",
    ] {
        let response = world.send(post("/v1/sign-in/test", &body, Some(media_type)));
        assert_eq!(response.status(), 200, "{media_type}: {}", text(&response));
    }
}

#[test]
fn arc_7_a_form_route_must_have_the_form_media_type() {
    let world = World::new();
    let form = "application/x-www-form-urlencoded";
    let response = world.send(post("/v1/test/form", "a=1", Some(form)));
    assert_eq!(json(&response), serde_json::json!({ "a": "1" }));
    let response = world.send(post("/v1/test/form", "a=1", Some("application/json")));
    expect_problem(&response, 415, "malformed_request");
}

#[test]
fn arc_7_a_get_needs_no_media_type() {
    let world = World::new();
    let response = world.send(plain(Method::GET, "/v1/session", ""));
    assert_eq!(response.status(), 200, "{}", text(&response));
}

#[test]
fn arc_7_the_media_type_check_comes_before_the_client_address() {
    let world = World::new();
    let request = post("/v1/sign-in/test", "{}", None);
    let response = now_or_never(world.service.handle(request)).unwrap();
    expect_problem(&response, 415, "malformed_request");
}

#[test]
fn arc_7_a_post_with_no_input_must_have_a_body_of_at_least_an_empty_object() {
    let world = World::new();
    let json_type = Some("application/json");
    let response = world.send(post("/v1/test/redirect", "", json_type));
    expect_problem(&response, 400, "malformed_request");
    let response = world.send(post("/v1/test/redirect", "{}", json_type));
    assert_eq!(response.status(), 303, "{}", text(&response));
    let mut browser = world.signed_in(world.user(1));
    let mut request = browser.request(Method::POST, "/v1/sessions/revoke", "");
    request
        .headers_mut()
        .insert(CONTENT_TYPE, "application/json".parse().unwrap());
    let response = world.send(request);
    browser.apply(&response);
    expect_problem(&response, 400, "malformed_request");
}

#[test]
fn arc_7_a_post_route_with_no_input_refuses_an_empty_body() {
    let world = World::new();
    let json_type = Some("application/json");
    let response = world.send(post("/v1/test/none", "", json_type));
    expect_problem(&response, 400, "malformed_request");
    for body in ["{}", r#"{"a":1}"#] {
        let response = world.send(post("/v1/test/none", body, json_type));
        assert_eq!(response.status(), 204, "{body}: {}", text(&response));
    }
}

#[test]
fn arc_7_a_post_with_no_input_refuses_a_body_that_is_not_a_json_object() {
    let json_type = Some("application/json");
    for body in ["text", "[]", "1", "null", r#""{}""#, "{"] {
        let world = World::new();
        let response = world.send(post("/v1/test/none", body, json_type));
        expect_problem(&response, 400, "malformed_request");
    }
}

// ADP-1

#[test]
fn adp_1_a_body_over_the_limit_is_refused() {
    let world = World::with(TestFeature { two_factor: false }, |builder| {
        builder.body_limit(16)
    });
    let user = world.user(1);
    let response = world.send(plain(Method::POST, "/v1/sign-in/test", &sign_in_body(user)));
    expect_problem(&response, 413, "malformed_request");
}

#[test]
fn adp_2_the_problem_of_a_body_that_is_too_large_is_the_problem_of_a_route() {
    let world = World::with(TestFeature { two_factor: false }, |builder| {
        builder.body_limit(16)
    });
    let user = world.user(1);
    let mut request = plain(Method::POST, "/v1/sign-in/test", &sign_in_body(user));
    request
        .headers_mut()
        .insert("x-request-id", "req-413".parse().unwrap());
    let (parts, _) = request.clone().into_parts();
    let route = world.send(request);
    let problem = world.service.body_too_large(&parts);
    expect_problem(&problem, 413, "malformed_request");
    assert_eq!(problem.headers(), route.headers());
    assert_eq!(text(&problem), text(&route));
}

#[test]
fn adp_1_the_service_is_a_tower_service_that_is_always_ready() {
    use core::task::{Context, Poll, Waker};
    use tower_service::Service;

    fn is_send<T: Send>(_: &T) {}

    let world = World::new();
    let mut service = world.service.clone();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        Service::<Request<Buffered>>::poll_ready(&mut service, &mut cx),
        Poll::Ready(Ok(()))
    ));
    let mut request = plain(Method::GET, "/v1/session", "");
    request
        .extensions_mut()
        .insert(pqauth_http::PeerAddress(world::CLIENT.parse().unwrap()));
    let future = service.call(request);
    is_send(&future);
    let response = now_or_never(future).unwrap().unwrap();
    assert_eq!(response.status(), 200);
}

// The input sources of a feature route (API-10).

#[test]
fn api_10_a_feature_route_gets_its_path_query_form_or_no_input_as_json() {
    let world = World::new();
    let mut browser = world.signed_in(world.user(1));
    let response = browser.send(&world, Method::GET, "/v1/test/echo/ada", "");
    assert_eq!(json(&response), serde_json::json!({ "name": "ada" }));
    let response = world.send(plain(Method::GET, "/v1/test/query?a=1&b=x%20y", ""));
    assert_eq!(json(&response), serde_json::json!({ "a": "1", "b": "x y" }));
    let form = Some("application/x-www-form-urlencoded");
    let response = world.send(post("/v1/test/form", "a=1&b=x+y", form));
    assert_eq!(json(&response), serde_json::json!({ "a": "1", "b": "x y" }));
    let response = world.send(plain(Method::GET, "/v1/test/none", ""));
    assert_eq!(response.status(), 204);
}

#[test]
fn ses_5_the_service_checks_the_requirement_of_a_feature_route() {
    let world = World::new();
    let response = world.send(plain(Method::GET, "/v1/test/echo/ada", ""));
    expect_problem(&response, 401, "unauthenticated");
}

#[test]
fn arc_2_a_redirect_effect_gives_303_with_the_location() {
    let world = World::new();
    let response = world.send(plain(Method::POST, "/v1/test/redirect", "{}"));
    assert_eq!(response.status(), 303);
    assert!(
        response.headers()["location"]
            .to_str()
            .unwrap()
            .ends_with("/home")
    );
}

#[test]
fn cry_5_the_debug_form_of_a_response_with_a_session_cookie_does_not_show_the_token() {
    let world = World::new();
    let mut browser = Browser::default();
    let body = sign_in_body(world.user(1));
    let response = browser.send(&world, Method::POST, "/v1/sign-in/test", &body);
    let token = browser.cookie(SESSION).unwrap();
    assert!(token.starts_with("pqs_"));
    let text = format!("{response:?}");
    assert!(text.contains("set-cookie"), "{text}");
    assert!(!text.contains(token), "{text}");
}

// ADP-1: a header with one value (decided on 2026-12-21)

/// Sets the fields of the header `name` in `request` to `values`, in their sequence.
fn with_fields(
    mut request: Request<Buffered>,
    name: &'static str,
    values: &[&str],
) -> Request<Buffered> {
    request.headers_mut().remove(name);
    for value in values {
        request.headers_mut().append(name, value.parse().unwrap());
    }
    request
}

/// Sends a sign-out from a trusted origin with `site`, and with `values` as the fields of `name`.
/// Thus only `values` can make the cross-site check fail. The world trusts `https://admin.example`.
fn sign_out(site: Option<&'static str>, name: &'static str, values: &[&str]) -> (u16, String) {
    let trusted = Origin::parse("https://admin.example").unwrap();
    let world = World::with(TestFeature { two_factor: false }, |builder| {
        builder.trusted_origins(TrustedOrigins::new([trusted]))
    });
    let browser = world.signed_in(world.user(1));
    let request = browser.request(Method::DELETE, "/v1/session", "");
    let request = with_fields(request, "sec-fetch-site", site.as_slice());
    let response = world.send(with_fields(request, name, values));
    if response.status() == 204 {
        return (204, String::new());
    }
    problem(&response)
}

#[test]
fn adp_1_api_5_two_origin_fields_are_one_joined_value_and_are_refused() {
    let refused = (403, String::from("origin_not_allowed"));
    let (trusted, evil) = ("https://admin.example", "https://evil.example");
    for site in [None, Some("cross-site")] {
        assert_eq!(sign_out(site, "origin", &[trusted]).0, 204);
        for (first, second) in [(trusted, evil), (evil, trusted), (trusted, trusted)] {
            let joined = format!("{first}, {second}");
            assert_eq!(sign_out(site, "origin", &[&joined]), refused, "{joined}");
            assert_eq!(
                sign_out(site, "origin", &[first, second]),
                refused,
                "{site:?} {joined}"
            );
        }
    }
}

#[test]
fn adp_1_api_5_two_sec_fetch_site_fields_are_one_joined_value_and_are_refused() {
    let refused = (403, String::from("origin_not_allowed"));
    let name = "sec-fetch-site";
    // `none` is always refused. The other two values pass, because the origin is trusted.
    for (first, second) in [
        ("same-origin", "cross-site"),
        ("cross-site", "same-origin"),
        ("same-origin", "none"),
        ("none", "same-origin"),
        ("same-origin", "same-origin"),
    ] {
        let joined = format!("{first}, {second}");
        assert_eq!(sign_out(None, name, &[&joined]), refused, "{joined}");
        assert_eq!(sign_out(None, name, &[first, second]), refused, "{joined}");
    }
}

#[test]
fn adp_1_arc_7_two_content_type_fields_are_one_joined_value_and_give_415() {
    let world = World::new();
    let body = sign_in_body(world.user(1));
    let json = "application/json";
    for (first, second) in [(json, json), (json, "text/plain"), ("text/plain", json)] {
        let joined = format!("{first}, {second}");
        for values in [&[joined.as_str()][..], &[first, second]] {
            let request = post("/v1/sign-in/test", &body, None);
            let response = world.send(with_fields(request, "content-type", values));
            expect_problem(&response, 415, "malformed_request");
        }
    }
}

#[test]
fn adp_1_ses_11_two_user_agent_fields_are_stored_as_one_joined_text_with_the_length_limit() {
    let stored = |values: &[&str]| {
        let world = World::new();
        let body = sign_in_body(world.user(1));
        let mut browser = Browser::default();
        let request = browser.request(Method::POST, "/v1/sign-in/test", &body);
        browser.apply(&world.send(with_fields(request, "user-agent", values)));
        let list = json(&world.send(browser.request(Method::GET, "/v1/sessions", "")));
        list["items"][0]["user_agent"].as_str().unwrap().to_owned()
    };
    assert_eq!(stored(&["first", "second"]), "first, second");
    assert_eq!(stored(&["first, second"]), "first, second");
    let (first, second) = ("a".repeat(200), "b".repeat(200));
    let limited = format!("{first}, {}", "b".repeat(54));
    assert_eq!(stored(&[&first, &second]), limited);
}

#[test]
fn adp_1_api_2_two_request_id_fields_are_one_joined_value_and_give_a_new_identifier() {
    // The entropy of each world is equal. Thus the new identifiers are also equal.
    let identifier = |values: &[&str]| {
        let request = plain(Method::GET, "/v1/session", "");
        let response = World::new().send(with_fields(request, "x-request-id", values));
        let value = response.headers()["x-request-id"].to_str().unwrap();
        value.to_owned()
    };
    let new = identifier(&[]);
    assert!(new.starts_with("req_"), "{new}");
    assert_eq!(identifier(&["abc-1, abc-2"]), new);
    assert_eq!(identifier(&["abc-1", "abc-2"]), new);
    assert_eq!(identifier(&["abc-1", "abc-1"]), new);
}

#[test]
fn adp_1_api_5_a_field_that_is_not_text_and_a_trusted_field_are_refused() {
    let (origin, site) = ("https://app.example", "sec-fetch-site");
    let not_text = HeaderValue::from_bytes(b"\xe9").unwrap();
    for (sites, name, trusted, status, code) in [
        (&[][..], "origin", origin, 403, "origin_not_allowed"),
        (&["cross-site"], "origin", origin, 403, "origin_not_allowed"),
        (&[], site, "same-origin", 400, "malformed_request"),
    ] {
        let world = World::new();
        let browser = world.signed_in(world.user(1));
        let send = |values: &[&HeaderValue]| {
            let request = browser.request(Method::DELETE, "/v1/session", "");
            let mut request = with_fields(with_fields(request, site, sites), name, &[]);
            for value in values {
                request.headers_mut().append(name, (*value).clone());
            }
            world.send(request)
        };
        let trusted = HeaderValue::from_static(trusted);
        for values in [[&not_text, &trusted], [&trusted, &not_text]] {
            expect_problem(&send(&values), status, code);
        }
        // Without the field that is not text, the request passes. Thus only that field refuses it.
        assert_eq!(send(&[&trusted]).status(), 204, "{name}");
    }
}

#[test]
fn adp_1_api_5_an_empty_field_and_a_trusted_field_are_refused() {
    let refused = (403, String::from("origin_not_allowed"));
    for (site, name, trusted) in [
        (None, "origin", "https://admin.example"),
        (Some("cross-site"), "origin", "https://admin.example"),
        (None, "sec-fetch-site", "same-origin"),
    ] {
        assert_eq!(sign_out(site, name, &[trusted]).0, 204, "{name}");
        for values in [["", trusted], [trusted, ""]] {
            assert_eq!(sign_out(site, name, &values), refused, "{name} {values:?}");
        }
    }
}

#[test]
fn adp_1_api_5_with_one_same_origin_field_the_check_does_not_read_two_origin_fields() {
    let (trusted, evil) = ("https://admin.example", "https://evil.example");
    for values in [[trusted, evil], [evil, trusted], [evil, evil]] {
        let result = sign_out(Some("same-origin"), "origin", &values);
        assert_eq!(result, (204, String::new()), "{values:?}");
    }
}

#[test]
fn adp_1_arc_7_the_media_type_check_does_not_read_a_second_field_after_the_parameters() {
    // The check examines only the media type before the parameters, that is, the text before the
    // first `;`. The second field comes after it in the joined value. Thus the request passes.
    let (first, second) = ("application/json; charset=utf-8", "text/plain");
    let joined = format!("{first}, {second}");
    for values in [&[joined.as_str()][..], &[first, second]] {
        let world = World::new();
        let request = post("/v1/sign-in/test", &sign_in_body(world.user(1)), None);
        let response = world.send(with_fields(request, "content-type", values));
        assert_eq!(response.status(), 200, "{}", text(&response));
    }
}

/// Sends `request` with a field of the header `name` for each value. A value can be bytes that are not text.
fn send_values(
    world: &World,
    mut request: Request<Buffered>,
    name: &'static str,
    values: &[&[u8]],
) -> http::Response<Buffered> {
    for value in values {
        let value = HeaderValue::from_bytes(value).unwrap();
        request.headers_mut().append(name, value);
    }
    world.send(request)
}

#[test]
fn adp_1_api_4_two_authorization_fields_are_one_joined_value_and_give_no_credential() {
    let world = World::new();
    let good = format!("Bearer {}", bearer_sign_in(&world));
    let browser = world.signed_in(world.user(2));
    let name = "authorization";
    // A session cookie that is valid does not authenticate a request with a bearer that is not valid.
    for cookies in [&Browser::default(), &browser] {
        let send = |values: &[&str]| {
            let values: Vec<_> = values.iter().map(|value| value.as_bytes()).collect();
            let request = cookies.request(Method::GET, "/v1/devices", "");
            // The browser origin has no permission for the bearer transport (API-4).
            let request = with_fields(request, "origin", &[]);
            send_values(&world, request, name, &values)
        };
        assert_eq!(send(&[&good]).status(), 200);
        expect_problem(&send(&["Bearer pqs_unknown"]), 401, "unauthenticated");
        for (first, second) in [
            (good.as_str(), "Bearer pqs_unknown"),
            ("Bearer pqs_unknown", good.as_str()),
            (&good, &good),
            (&good, "Basic YTpi"),
            (&good, ""),
        ] {
            let joined = format!("{first}, {second}");
            for values in [&[joined.as_str()][..], &[first, second]] {
                let response = send(values);
                expect_problem(&response, 401, "unauthenticated");
                assert!(set_cookie(&response, SESSION).is_none());
            }
        }
    }
}

/// Gives the user of the session for two fields, and then for one field with the joined value. The
/// value is `null` if the request has no credential.
fn users_of_two_and_joined(world: &World, browser: &Browser, fields: [&str; 2]) -> [Value; 2] {
    let joined = fields.join(", ");
    [&fields[..], &[&joined]].map(|values| {
        let request = browser.request(Method::GET, "/v1/session", "");
        // The browser origin has no permission for the bearer transport (API-4).
        let request = with_fields(request, "origin", &[]);
        let response = world.send(with_fields(request, "authorization", values));
        assert_eq!(response.status(), 200, "{fields:?}: {}", text(&response));
        json(&response)["user"]["id"].clone()
    })
}

/// A field that does not start with the bearer scheme hides a bearer that follows it. Thus the
/// request has no bearer, and only the cookie authenticates.
fn only_the_cookie_authenticates(first: &str) {
    let world = World::new();
    let good = format!("Bearer {}", bearer_sign_in(&world));
    let browser = world.signed_in(world.user(2));
    let user = json!(world::fixtures_user(2));
    let users = |browser: &Browser| users_of_two_and_joined(&world, browser, [first, &good]);
    assert_eq!(users(&browser), [user.clone(), user]);
    assert_eq!(users(&Browser::default()), [Value::Null, Value::Null]);
}

#[test]
fn adp_1_api_4_after_a_basic_field_a_bearer_field_has_no_effect_and_the_cookie_authenticates() {
    only_the_cookie_authenticates("Basic x");
}

#[test]
fn adp_1_api_4_after_an_empty_field_a_bearer_field_has_no_effect_and_the_cookie_authenticates() {
    only_the_cookie_authenticates("");
}

#[test]
fn adp_1_api_4_two_fields_with_a_session_token_have_no_effect_when_the_bearer_transport_is_off() {
    // The service of this world does not enable the bearer transport.
    let world = World::local();
    let sign_in = |n| {
        let body = sign_in_body(world.user(n));
        let mut browser = Browser::default();
        browser.apply(&world.send(plain(Method::POST, "/v1/sign-in/test", &body)));
        browser
    };
    let first = sign_in(1);
    let good = format!("Bearer {}", first.cookie("pqauth.session").unwrap());
    let user = json!(world::fixtures_user(2));
    let browser = sign_in(2);
    for fields in [[good.as_str(), &good], [&good, "Basic x"]] {
        let users = |browser| users_of_two_and_joined(&world, browser, fields);
        assert_eq!(users(&browser), [user.clone(), user.clone()]);
        assert_eq!(users(&Browser::default()), [Value::Null, Value::Null]);
    }
}

#[test]
fn adp_1_api_4_an_authorization_field_that_is_not_text_is_refused_in_each_position() {
    let world = World::new();
    let good = format!("Bearer {}", bearer_sign_in(&world));
    let good = good.as_bytes();
    let send = |values: &[&[u8]]| {
        let request = plain(Method::GET, "/v1/devices", "");
        send_values(&world, request, "authorization", values)
    };
    for values in [[b"\xe9", good], [good, b"\xe9"]] {
        expect_problem(&send(&values), 400, "malformed_request");
    }
    assert_eq!(send(&[good]).status(), 200);
}

#[test]
fn adp_1_api_7_two_challenge_fields_are_one_joined_value_and_are_not_the_binding() {
    // Each request has its own world. Thus the rate limit has no effect.
    let send = |has_cookie: bool, values: &dyn Fn(&str) -> Vec<Vec<u8>>| {
        let world = World::two_factor();
        let user = world.user(1);
        let body = format!(r#"{{"user":"{user}","token_transport":"body"}}"#);
        let response = world.send(plain(Method::POST, "/v1/sign-in/test", &body));
        let challenge = &json(&response)["challenge"];
        let good = challenge["binding"].as_str().unwrap();
        let id = challenge["id"].as_str().unwrap();
        let mut browser = Browser::default();
        if has_cookie {
            let cookie = String::from("__Host-pqauth.challenge");
            browser.cookies.insert(cookie, good.to_owned());
        }
        let body = format!(r#"{{"method":"totp","code":"{GOOD_CODE}"}}"#);
        let path = format!("/v1/challenges/{id}/verify");
        let request = browser.request(Method::POST, &path, &body);
        let values = values(good);
        let values: Vec<_> = values.iter().map(Vec::as_slice).collect();
        send_values(&world, request, "x-pqauth-challenge", &values)
    };
    let not_text = || b"\xe9".to_vec();
    // The service reads the header first. Thus the correct cookie does not replace the header.
    for cookie in [false, true] {
        assert_eq!(send(cookie, &|good| vec![good.into()]).status(), 200);
        let refused = |values: &dyn Fn(&str) -> Vec<Vec<u8>>| {
            expect_problem(&send(cookie, values), 404, "not_found");
        };
        refused(&|_| vec![b"incorrect".to_vec()]);
        refused(&|good| vec![format!("{good}, incorrect").into()]);
        refused(&|good| vec![good.into(), b"incorrect".to_vec()]);
        refused(&|good| vec![b"incorrect".to_vec(), good.into()]);
        refused(&|good| vec![good.into(), good.into()]);
        let response = send(cookie, &|good| vec![not_text(), good.into()]);
        expect_problem(&response, 400, "malformed_request");
        let response = send(cookie, &|good| vec![good.into(), not_text()]);
        expect_problem(&response, 400, "malformed_request");
    }
}
