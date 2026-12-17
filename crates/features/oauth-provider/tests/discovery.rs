//! The two discovery documents (OAP-13, RFC 8414, `OpenID` Connect Discovery 1.0).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use http::header::{CACHE_CONTROL, HOST};
use http::{Method, Request};
use pqauth_core::user::{User, UserStore as _};
use pqauth_http::{AuthService, Buffered, ClientAddressSource, PeerAddress};
use pqauth_oauth_provider::OAuthProviderConfig;
use pqauth_testkit::conformance::ConformanceStore as _;
use pqauth_testkit::{fixtures, now_or_never};
use pqauth_types::Email;
use serde_json::{Value, json};
use world::endpoints::*;
use world::flow::*;
use world::tokens::*;
use world::{ISSUER, World, with};

const OPENID: &str = "/.well-known/openid-configuration";
const OAUTH: &str = "/.well-known/oauth-authorization-server";
/// The path at the root of the host for the mount point of [`ISSUER`] (RFC 8414).
const AT_ROOT: &str = "/.well-known/oauth-authorization-server/auth";

fn get(world: &World, path: &str) -> Tokens {
    let request = Request::builder().method(Method::GET).uri(path);
    // The issuer comes from the configuration, not from the request.
    let request = request.header(HOST, "attacker.example");
    world.send_token(request.body(Buffered::empty()).unwrap())
}

fn document(world: &World) -> Value {
    get(world, OPENID).ok().body
}

#[test]
fn oap_13_the_two_documents_have_the_same_content() {
    let world = World::new();
    let expected = json!({
        "issuer": "https://app.example/auth",
        "authorization_endpoint": "https://app.example/auth/oauth2/authorize",
        "token_endpoint": "https://app.example/auth/oauth2/token",
        "userinfo_endpoint": "https://app.example/auth/oauth2/userinfo",
        "jwks_uri": "https://app.example/auth/v1/jwks",
        "introspection_endpoint": "https://app.example/auth/oauth2/introspect",
        "revocation_endpoint": "https://app.example/auth/oauth2/revoke",
        "end_session_endpoint": "https://app.example/auth/oauth2/end-session",
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
        "code_challenge_methods_supported": ["S256"],
        "subject_types_supported": ["public", "pairwise"],
        "id_token_signing_alg_values_supported": ["ML-DSA-65"],
        "token_endpoint_auth_methods_supported":
            ["client_secret_basic", "client_secret_post", "none"],
        "introspection_endpoint_auth_methods_supported":
            ["client_secret_basic", "client_secret_post"],
        "revocation_endpoint_auth_methods_supported":
            ["client_secret_basic", "client_secret_post", "none"],
        "scopes_supported": ["openid", "profile", "email", "offline_access"],
        "claims_supported": [
            "iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "sid", "amr", "acr",
            "name", "picture", "updated_at", "email", "email_verified",
        ],
        "authorization_response_iss_parameter_supported": true,
        "claims_parameter_supported": false,
        "request_parameter_supported": false,
        "request_uri_parameter_supported": false,
    });
    assert_eq!(document(&world), expected);
    assert_eq!(get(&world, OAUTH).ok().body, expected);
}

#[test]
fn oap_13_a_client_can_cache_a_document_as_the_key_set() {
    let world = World::new();
    let expected = &get(&world, "/v1/jwks").headers[CACHE_CONTROL];
    assert_ne!(expected, "no-store");
    for path in [OPENID, OAUTH, AT_ROOT] {
        let answer = get(&world, path).ok();
        assert_eq!(&answer.headers[CACHE_CONTROL], expected, "{path}");
    }
}

#[test]
fn oap_13_the_document_is_also_at_the_root_of_the_host() {
    let world = World::new();
    let expected = document(&world);
    assert_eq!(get(&world, AT_ROOT).ok().body, expected);
    // The same path, for an adapter that does not remove the mount point.
    let mounted = AuthService::builder(world.auth.clone())
        .client_address(ClientAddressSource::Socket)
        .mount("/auth")
        .build()
        .unwrap();
    let request = Request::builder().uri(AT_ROOT);
    let mut request = request.body(Buffered::empty()).unwrap();
    let address = PeerAddress("192.0.2.10".parse().unwrap());
    request.extensions_mut().insert(address);
    let answer = now_or_never(mounted.handle(request)).unwrap();
    let body: Value = serde_json::from_slice(answer.body().bytes()).unwrap();
    assert_eq!(body, expected);
    // The end of the path must be the path of the issuer.
    for end in [
        "/", "/other", "/auth/", "/auth/x", "/AUTH", "//auth", "/%61uth",
    ] {
        let answer = get(&world, &format!("{OAUTH}{end}"));
        assert_eq!(answer.status, 404, "{end}");
        assert_eq!(answer.body["code"], "not_found", "{end}");
    }
}

#[test]
fn api_10_oap_13_the_openapi_document_of_the_server_has_the_operations_of_the_standard() {
    let world = World::new();
    let paths = &get(&world, "/v1/openapi.json").ok().body["paths"];
    for (path, method, operation) in [
        ("/oauth2/userinfo", "get", "userinfo"),
        ("/oauth2/userinfo", "post", "userinfo_form"),
        ("/oauth2/introspect", "post", "introspect"),
        ("/oauth2/revoke", "post", "revoke"),
        (OPENID, "get", "openid_configuration"),
        (OAUTH, "get", "server_metadata"),
        (
            "/.well-known/oauth-authorization-server/{issuer}",
            "get",
            "root_server_metadata",
        ),
    ] {
        let id = format!("oauth_provider.{operation}");
        assert_eq!(paths[path][method]["operationId"], id, "{method} {path}");
    }
}

#[test]
fn oap_13_an_issuer_with_no_path_has_no_document_at_a_longer_path() {
    let world = World::with(|parts| parts.tokens.mount = String::new());
    let body = document(&world);
    assert_eq!(body["issuer"], "https://app.example");
    assert_eq!(body["token_endpoint"], "https://app.example/oauth2/token");
    assert_eq!(get(&world, AT_ROOT).status, 404);
}

#[test]
fn oap_3_oap_13_pair_wise_subjects_are_listed_only_with_a_key_version() {
    let world = World::with(|parts| parts.config = OAuthProviderConfig::new("/authorize"));
    assert_eq!(
        document(&world)["subject_types_supported"],
        json!(["public"])
    );
}

/// Gives the texts of a list of the document.
fn listed(document: &Value, name: &str) -> Vec<String> {
    let items = document[name].as_array().unwrap();
    let text = |item: &Value| item.as_str().unwrap().to_owned();
    items.iter().map(text).collect()
}

// Each listed value is true. Each test below reads the document and uses the value.

#[test]
fn oap_13_each_listed_endpoint_is_a_route() {
    let world = World::new();
    let document = document(&world);
    let mut count = 0;
    for (name, value) in document.as_object().unwrap() {
        if !(name.ends_with("_endpoint") || name.ends_with("_uri")) {
            continue;
        }
        let path = value.as_str().unwrap().strip_prefix(ISSUER).unwrap();
        assert!(
            world.auth.routes().any(|route| route.path == path),
            "{name}"
        );
        count += 1;
    }
    assert_eq!(count, 7);
}

#[test]
fn oap_13_each_listed_grant_type_operates_and_no_other() {
    let world = World::new();
    let client = world.client();
    let code = world.new_code(&client, world.user(2, &[]), OFFLINE);
    let mut refresh = String::new();
    for grant in listed(&document(&world), "grant_types_supported") {
        let form = match grant.as_str() {
            "authorization_code" => code_form(&code),
            "refresh_token" => refresh_form(&refresh),
            _ => credentials_form().set("resource", API),
        };
        let form = form.set("grant_type", &grant);
        let answer = world.token(&client, &form).ok();
        if answer.has("refresh_token") {
            answer.refresh().clone_into(&mut refresh);
        }
    }
    for grant in [
        "password",
        "implicit",
        "urn:ietf:params:oauth:grant-type:jwt-bearer",
    ] {
        let answer = world.token(&client, &form(&[("grant_type", grant)]));
        assert_eq!(answer.error(), UNSUPPORTED_GRANT_TYPE, "{grant}");
    }
}

#[test]
fn oap_13_each_listed_authentication_method_operates_at_its_endpoint() {
    let endpoints = [
        ("token_endpoint_auth_methods_supported", TOKEN),
        ("introspection_endpoint_auth_methods_supported", INTROSPECT),
        ("revocation_endpoint_auth_methods_supported", REVOKE),
    ];
    for method in ["client_secret_basic", "client_secret_post", "none"] {
        let world = World::new();
        let document = document(&world);
        let client = world.client_with(|body| {
            let body = with(body, "token_endpoint_auth_method", json!(method));
            with(
                body,
                "grant_types",
                json!(["authorization_code", "refresh_token"]),
            )
        });
        let code = world.new_code(&client, world.user(2, &[]), SCOPES);
        for (name, path) in endpoints {
            let params = if path == TOKEN {
                code_form(&code)
            } else {
                form(&[("token", "x")])
            };
            let (params, header) = match method {
                "client_secret_basic" => (params, Some(basic(&client.id, &client.secret))),
                "none" => (params.set("client_id", &client.id), None),
                _ => {
                    let params = params.set("client_id", &client.id);
                    (params.set("client_secret", &client.secret), None)
                }
            };
            let answer = world.userinfo_with(&Method::POST, path, header.as_deref(), Some(&params));
            let is_listed = listed(&document, name).iter().any(|item| item == method);
            assert_eq!(
                answer.status == 200,
                is_listed,
                "{method} {path} {answer:?}"
            );
        }
    }
}

#[test]
fn oap_13_the_listed_values_of_the_authorization_response_and_of_the_id_token_are_true() {
    let world = World::new();
    let document = document(&world);
    let client = world.client();
    let visitor = world.visitor(world.user(2, &[]));
    let [response_type] = &listed(&document, "response_types_supported")[..] else {
        panic!("one response type");
    };
    let [method] = &listed(&document, "code_challenge_methods_supported")[..] else {
        panic!("one method");
    };
    let params = request(&client, SCOPES)
        .set("response_type", response_type)
        .set("code_challenge_method", method)
        .set("prompt", "consent");
    let id = visitor.start(&world, &params);
    let location = visitor.decide(&world, &id, true).redirect_to().to_owned();
    // The response mode is query, and the response has iss.
    let query = query(&location);
    assert_eq!(document["response_modes_supported"], json!(["query"]));
    assert_eq!(query["iss"], document["issuer"].as_str().unwrap());
    let tokens = world.token(&client, &code_form(&query["code"])).ok();
    let header = tokens.id().split('.').next().unwrap();
    let header: Value =
        serde_json::from_slice(&pqauth_codec::base64url::decode(header).unwrap()).unwrap();
    let algorithms = &document["id_token_signing_alg_values_supported"];
    assert_eq!(algorithms, &json!([header["alg"]]));
    assert_eq!(
        world.id_claims(&client, tokens.id())["iss"],
        document["issuer"]
    );
}

#[test]
fn oap_13_the_server_does_not_use_a_parameter_that_it_does_not_support() {
    let world = World::new();
    let document = document(&world);
    let client = world.client();
    let visitor = world.visitor(world.user(2, &[]));
    for name in ["request", "request_uri"] {
        assert_eq!(
            document[format!("{name}_parameter_supported")],
            json!(false)
        );
        let params = request(&client, SCOPES).set(name, "https://app.example.com/r");
        let error = visitor.authorize(&world, &params).query()["error"].clone();
        assert_eq!(error, format!("{name}_not_supported"));
    }
    assert_eq!(document["claims_parameter_supported"], json!(false));
    let claims = r#"{"userinfo":{"name":{"essential":true}}}"#;
    let params = request(&client, "openid").without("resource");
    let code = visitor.code(&world, &params.set("claims", claims));
    let tokens = world.token(&client, &code_form(&code)).ok();
    let body = world.userinfo(tokens.access()).ok().body;
    assert_eq!(body.as_object().unwrap().len(), 1);
}

#[test]
fn oap_13_each_listed_scope_and_claim_operates() {
    let world = World::new();
    let document = document(&world);
    let client = world.client_with(with_profile);
    let store = &world.ports.store;
    let user = User {
        id: fixtures::user_id(11),
        email: Some(Email::new("ada@example.com")),
        email_verified_at: Some(world.at(0)),
        name: Some(String::from("Ada")),
    };
    let created = now_or_never(store.create_user(&user, world.at(0))).unwrap();
    assert_eq!(created, Ok(()));
    let image = "https://example.com/ada.png";
    now_or_never(store.set_user_image(user.id, image)).unwrap();
    let mut scopes = listed(&document, "scopes_supported");
    let params = request(&client, &scopes.join(" ")).without("resource");
    let code = world.visitor(user.id).code(&world, &params);
    let tokens = world.token(&client, &code_form(&code)).ok();
    let mut given: Vec<&str> = tokens.scope().split(' ').collect();
    scopes.sort_unstable();
    given.sort_unstable();
    assert_eq!(given, scopes);
    let mut claims = world.id_claims(&client, tokens.id());
    let claims = claims.as_object_mut().unwrap();
    let mut userinfo = world.userinfo(tokens.access()).ok().body;
    claims.append(userinfo.as_object_mut().unwrap());
    let mut expected = listed(&document, "claims_supported");
    expected.sort_unstable();
    let mut names: Vec<&String> = claims.keys().collect();
    names.sort_unstable();
    assert_eq!(names, expected.iter().collect::<Vec<_>>());
}

#[test]
fn oap_13_each_listed_subject_type_operates() {
    let world = World::new();
    let client = world.client();
    for subject in listed(&document(&world), "subject_types_supported") {
        let body = with(world::confidential(), "subject_type", json!(subject));
        let (_, created) = client.admin.client(&world, &body);
        assert_eq!(created["client"]["subject_type"], json!(subject));
    }
}
