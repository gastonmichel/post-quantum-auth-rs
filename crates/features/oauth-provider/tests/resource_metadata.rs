//! The metadata document of a resource on the host of pqauth (OAP-15, RFC 9728).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::sync::Arc;

use http::header::{CACHE_CONTROL, CONTENT_TYPE, HOST};
use http::{Method, Request};
use pqauth_core::Auth;
use pqauth_http::{AuthService, Buffered, ClientAddressSource, PeerAddress};
use pqauth_oauth_provider::{
    AuthOAuthProvider as _, OAuthProviderConfig, OAuthProviderFeature, ResourceCreation,
};
use pqauth_testkit::{MemoryKeyValue, TestPorts, fixtures, now_or_never};
use pqauth_tokens::{TokensConfig, TokensFeature};
use serde_json::{Value, json};
use world::tokens::Tokens;
use world::{Browser, ISSUER, RESOURCES, World};

const PATH: &str = "/.well-known/oauth-protected-resource";

fn get_from(world: &World, host: &str, path: &str) -> Tokens {
    let request = Request::builder().method(Method::GET).uri(path);
    let request = request.header(HOST, host);
    world.send_token(request.body(Buffered::empty()).unwrap())
}

fn get(world: &World, end: &str) -> Tokens {
    get_from(world, "app.example", &format!("{PATH}{end}"))
}

/// Examines that the answer does not tell that a resource exists.
fn not_found(world: &World, end: &str) {
    let answer = get(world, end);
    assert_eq!(answer.status, 404, "{end}");
    assert_eq!(answer.body["code"], "not_found", "{end}");
    assert!(answer.body.get("detail").is_none(), "{answer:?}");
}

fn create(world: &World, admin: &Browser, identifier: &str, scopes: &Value) {
    let body = json!({"identifier": identifier, "name": "Notes", "scopes": scopes});
    let answer = admin.post(world, RESOURCES, &body);
    assert_eq!(answer.status, 200, "{answer:?}");
}

fn world() -> (World, Browser) {
    let world = World::new();
    let admin = world.administrator(1, &["admin"]);
    (world, admin)
}

#[test]
fn oap_15_the_document_of_a_resource_on_the_host_has_the_members_of_the_record() {
    let (world, admin) = world();
    create(
        &world,
        &admin,
        "https://app.example/mcp",
        &json!(["b", "a"]),
    );
    create(&world, &admin, "https://app.example/plain", &json!([]));
    let answer = get(&world, "/mcp").ok();
    let expected = json!({
        "resource": "https://app.example/mcp",
        "authorization_servers": [ISSUER],
        "scopes_supported": ["a", "b"],
        "bearer_methods_supported": ["header"],
        "resource_name": "Notes",
    });
    assert_eq!(answer.body, expected);
    assert_eq!(answer.headers[CONTENT_TYPE], "application/json");
    let answer = get(&world, "/plain").ok();
    assert!(!answer.has("scopes_supported"));
    // The cache rule is the rule of the key set.
    let keys = get_from(&world, "app.example", "/v1/jwks");
    assert_eq!(answer.headers[CACHE_CONTROL], keys.headers[CACHE_CONTROL]);
    assert_ne!(answer.headers[CACHE_CONTROL], "no-store");
}

#[test]
fn oap_15_the_comparison_of_the_path_is_exact() {
    let (world, admin) = world();
    for path in ["/mcp", "/v1/", "/a%2Fb", "//x", "/auth/mcp"] {
        create(
            &world,
            &admin,
            &format!("https://app.example{path}"),
            &json!([]),
        );
        let expected = format!("https://app.example{path}");
        assert_eq!(get(&world, path).ok().body["resource"], expected);
    }
    for end in [
        "", "/", "/mcp/", "/MCP", "/mcp/x", "/%6Dcp", "/v1", "/a/b", "/a%2fb", "/x", "/mcp%3Fx",
        "/other", "/auth", "x",
    ] {
        not_found(&world, end);
    }
}

#[test]
fn oap_15_the_root_of_the_host_is_first_the_identifier_with_no_slash() {
    let (world, admin) = world();
    not_found(&world, "");
    create(&world, &admin, "https://app.example/", &json!([]));
    assert_eq!(
        get(&world, "").ok().body["resource"],
        "https://app.example/"
    );
    create(&world, &admin, "https://app.example", &json!([]));
    assert_eq!(get(&world, "").ok().body["resource"], "https://app.example");
    not_found(&world, "/");
}

#[test]
fn oap_15_a_resource_of_a_different_host_has_no_document() {
    let (world, admin) = world();
    for identifier in [
        "https://mcp.example/mcp",
        "https://app.example:8443/mcp",
        "https://app.example.evil.example/mcp",
        "http://localhost/mcp",
        "https://mcp.example",
    ] {
        create(&world, &admin, identifier, &json!([]));
    }
    // The server never uses the host of the request.
    for host in [
        "app.example",
        "mcp.example",
        "app.example:8443",
        "localhost",
    ] {
        for end in ["", "/mcp", "//mcp.example/mcp", "/https://mcp.example/mcp"] {
            let answer = get_from(&world, host, &format!("{PATH}{end}"));
            assert_eq!(answer.status, 404, "{host} {end}");
        }
    }
    create(&world, &admin, "https://app.example/mcp", &json!([]));
    let body = get_from(&world, "mcp.example", &format!("{PATH}/mcp"))
        .ok()
        .body;
    assert_eq!(body["resource"], "https://app.example/mcp");
    assert_eq!(body["authorization_servers"], json!([ISSUER]));
}

#[test]
fn oap_15_a_base_url_with_a_port_has_the_document_of_a_resource_with_the_same_port() {
    let ports = TestPorts::new();
    let mut tokens = TokensConfig::new([]);
    tokens.mount = String::from("/auth");
    let store = || ports.store.clone();
    let provider = OAuthProviderFeature::new(OAuthProviderConfig::new("/authorize"), store());
    let auth = Auth::builder_unchecked()
        .base_url("http://localhost:3000")
        .unwrap()
        .store(store())
        .keyring(fixtures::keyring())
        .runtime(ports.runtime())
        .entropy(ports.entropy())
        .key_value(MemoryKeyValue::new(Arc::new(ports.clock.clone())))
        .feature(TokensFeature::new(tokens, store()))
        .feature(provider)
        .build()
        .unwrap();
    for identifier in [
        "http://localhost:3000/mcp",
        "http://localhost/a",
        "http://127.0.0.1:3000/b",
    ] {
        let resource = ResourceCreation::new(identifier, "Notes");
        let created = now_or_never(auth.oauth_provider().create_resource(&resource)).unwrap();
        assert!(created.is_ok(), "{created:?}");
    }
    let service = AuthService::builder(auth)
        .client_address(ClientAddressSource::Socket)
        .build()
        .unwrap();
    let get = |end: &str| {
        let request = Request::builder().uri(format!("{PATH}{end}"));
        let mut request = request.body(Buffered::empty()).unwrap();
        let address = PeerAddress("192.0.2.10".parse().unwrap());
        request.extensions_mut().insert(address);
        let answer = now_or_never(service.handle(request)).unwrap();
        let body = serde_json::from_slice::<Value>(answer.body().bytes()).unwrap();
        (answer.status().as_u16(), body)
    };
    let (status, body) = get("/mcp");
    assert_eq!(status, 200);
    assert_eq!(body["resource"], "http://localhost:3000/mcp");
    let issuer = "http://localhost:3000/auth";
    assert_eq!(body["authorization_servers"], json!([issuer]));
    assert_eq!(get("/a").0, 404);
    assert_eq!(get("/b").0, 404);
}

#[test]
fn oap_15_the_issuer_and_a_resource_with_a_query_have_no_document() {
    let (world, admin) = world();
    not_found(&world, "/auth");
    create(&world, &admin, "https://app.example/mcp?t=1", &json!([]));
    not_found(&world, "/mcp");
    not_found(&world, "/mcp?t=1");
    create(&world, &admin, "https://app.example?t=1", &json!([]));
    not_found(&world, "?t=1");
}

#[test]
fn oap_15_a_row_with_the_identifier_of_a_new_issuer_has_no_document() {
    // The application can change its mount point after the creation of a resource.
    let (world, admin) = world();
    create(&world, &admin, "https://app.example", &json!([]));
    create(&world, &admin, "https://app.example/api", &json!([]));
    for (mount, end, found) in [("", "", "/api"), ("/api", "/api", "")] {
        let world = World::on(world.ports.clone(), |parts| {
            parts.tokens.mount = mount.into();
        });
        not_found(&world, end);
        assert_eq!(get(&world, found).status, 200, "{mount}");
    }
}

#[test]
fn oap_15_a_deleted_resource_has_no_document() {
    let (world, admin) = world();
    let (path, _) = admin.resource(&world, &format!("{}/mcp", fixtures::BASE_URL));
    assert_eq!(get(&world, "/mcp").status, 200);
    assert_eq!(admin.delete(&world, &path).status, 204);
    not_found(&world, "/mcp");
}
