//! The access to the management routes through HTTP, and the checks of the builder
//! (OAP-11, OAP-10, ADM-1).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use http::Method;
use pqauth_core::events::Actor;
use pqauth_core::feature::FeatureId;
use pqauth_core::route::Route;
use pqauth_core::{ConfigProblem, ErrorCode};
use pqauth_oauth_provider::{
    AuthOAuthProvider as _, ClientAuthMethod, ClientChanges, ClientCreation, OAuthProviderConfig,
    OAuthProviderFeature, PageQuery, ResourceChanges, ResourceCreation,
};
use pqauth_testkit::{TestPorts, now_or_never};
use pqauth_tokens::{TokensConfig, TokensFeature};
use serde_json::{Value, json};
use world::{
    Answer, Browser, CLIENTS, DENIED, REAUTHENTICATE, RESOURCES, UNAUTHENTICATED, UNAVAILABLE,
    World, confidential, only, without,
};

/// One management route with a correct request.
struct Case {
    method: Method,
    path: String,
    body: Value,
    permission: (&'static str, &'static str),
}

/// Each management route. A new client and a new resource are the targets.
fn routes(world: &World) -> Vec<Case> {
    let provider = world.auth.oauth_provider();
    let mut creation = ClientCreation::new("Web", ClientAuthMethod::SecretBasic);
    creation.redirect_uris = vec![String::from("https://app.example.com/callback")];
    let client = now_or_never(provider.create_client(&creation));
    let client = client.unwrap().unwrap().client.client_id;
    let identifier = format!("https://{client}.example.com");
    let resource = ResourceCreation::new(&identifier, "API");
    let resource = now_or_never(provider.create_resource(&resource));
    let resource = resource.unwrap().unwrap().id;
    let client = format!("{CLIENTS}/{client}");
    let resource = format!("{RESOURCES}/{resource}");
    let new = json!({"identifier": format!("{identifier}/new"), "name": "New"});
    let name = || json!({"name": "New name"});
    let case = |method: Method, path: &str, body, resource, action| Case {
        method,
        path: path.to_owned(),
        body,
        permission: (resource, action),
    };
    let (c, r) = ("oauth_client", "oauth_resource");
    let rotate = format!("{client}/rotate-secret");
    vec![
        case(Method::GET, CLIENTS, json!({}), c, "list"),
        case(Method::POST, CLIENTS, confidential(), c, "create"),
        case(Method::GET, &client, json!({}), c, "get"),
        case(Method::PATCH, &client, name(), c, "update"),
        case(Method::POST, &rotate, json!({}), c, "rotate_secret"),
        case(Method::DELETE, &client, json!({}), c, "delete"),
        case(Method::GET, RESOURCES, json!({}), r, "list"),
        case(Method::POST, RESOURCES, new, r, "create"),
        case(Method::GET, &resource, json!({}), r, "get"),
        case(Method::PATCH, &resource, name(), r, "update"),
        case(Method::DELETE, &resource, json!({}), r, "delete"),
    ]
}

impl Case {
    fn send(&self, world: &World, browser: &Browser) -> Answer {
        browser.send(world, &self.method, &self.path, &self.body)
    }

    fn name(&self) -> String {
        format!("{} {}", self.method, self.path)
    }
}

/// Sends each route with `browser`. Each answer must be `expected`, and nothing is written.
fn all_give(world: &World, browser: &Browser, expected: (u16, &str)) {
    let routes = routes(world);
    let writes = world.racing.writes();
    for case in routes {
        let answer = case.send(world, browser);
        assert_eq!(answer.code(), expected, "{}", case.name());
    }
    assert_eq!(world.racing.writes(), writes);
}

#[test]
fn oap_11_the_table_of_the_tests_has_each_route_of_the_feature() {
    let world = World::new();
    let provider = world
        .auth
        .features()
        .find(|feature| feature.id() == FeatureId::OAuthProvider);
    // The other routes belong to the browser of a user (OAP-7), not to an administrator.
    let managed = |route: &&Route| {
        ["/v1/oauth/clients", "/v1/admin/oauth/"]
            .iter()
            .any(|prefix| route.path.starts_with(prefix))
    };
    let count = provider.unwrap().routes().iter().filter(managed).count();
    assert_eq!(routes(&world).len(), count);
    assert_eq!(world::permissions().count(), count);
}

#[test]
fn oap_11_a_request_with_no_session_gives_unauthenticated() {
    let world = World::new();
    all_give(&world, &Browser::anonymous(), UNAUTHENTICATED);
}

#[test]
fn oap_11_an_api_key_of_an_administrator_gives_permission_denied() {
    let world = World::new();
    let user = world.user(1, &["admin"]);
    all_give(&world, &world.script(user), DENIED);
}

#[test]
fn oap_11_a_user_with_no_global_role_gives_permission_denied() {
    let world = World::new();
    all_give(&world, &world.administrator(1, &[]), DENIED);
}

#[test]
fn oap_10_each_route_must_have_exactly_its_own_permission() {
    let world = World::new();
    for (n, (resource, action)) in (1..).step_by(2).zip(world::permissions()) {
        let allowed = world.administrator(n, &[&only(resource, action)]);
        let refused = world.administrator(n + 1, &[&without(resource, action)]);
        let routes = routes(&world);
        let case = routes
            .iter()
            .find(|case| case.permission == (resource, action))
            .unwrap();
        assert_eq!(
            case.send(&world, &refused).code(),
            DENIED,
            "{}",
            case.name()
        );
        let answer = case.send(&world, &allowed);
        assert!(answer.status < 300, "{}: {answer:?}", case.name());
    }
}

#[test]
fn oap_11_a_session_with_no_second_factor_must_authenticate_again() {
    let world = World::new();
    let user = world.user(1, &["admin"]);
    all_give(&world, &world.session(user, false), REAUTHENTICATE);
}

#[test]
fn oap_11_only_a_route_that_changes_state_must_have_a_fresh_proof() {
    let world = World::new();
    let admin = world.administrator(1, &["admin"]);
    world.advance(3_600);
    let routes = routes(&world);
    let writes = world.racing.writes();
    for case in routes {
        let answer = case.send(&world, &admin);
        if case.method == Method::GET {
            assert_eq!(answer.status, 200, "{}", case.name());
        } else {
            assert_eq!(answer.code(), REAUTHENTICATE, "{}", case.name());
        }
    }
    assert_eq!(world.racing.writes(), writes);
}

#[test]
fn oap_11_the_access_comes_before_the_input() {
    let world = World::new();
    let user = world.administrator(1, &[]);
    let unknown = "0193a5e2-7c3b-7d4e-8f1a-2b3c4d5e6f70";
    for path in [
        format!("{CLIENTS}/{unknown}"),
        format!("{CLIENTS}/x"),
        format!("{RESOURCES}/{unknown}"),
    ] {
        assert_eq!(user.get(&world, &path).code(), DENIED, "{path}");
        let body = json!({"name": 7});
        assert_eq!(user.patch(&world, &path, &body).code(), DENIED, "{path}");
    }
}

#[test]
fn oap_11_with_no_admin_feature_each_management_route_gives_unavailable() {
    let world = World::with(|parts| parts.admin = false);
    let user = world.user(1, &["admin"]);
    all_give(&world, &world.session(user, true), UNAVAILABLE);
}

#[test]
fn oap_11_the_application_uses_the_functions_with_no_admin_feature_and_no_permission() {
    let world = World::with(|parts| parts.admin = false);
    let provider = world.auth.oauth_provider();
    let creation = ResourceCreation::new("https://api.example.com", "API");
    let resource = now_or_never(provider.create_resource(&creation)).unwrap();
    let resource = resource.unwrap();
    let edit = ResourceChanges {
        name: Some(String::from("Other")),
        ..ResourceChanges::default()
    };
    let changed = now_or_never(provider.change_resource(resource.id, &edit)).unwrap();
    assert_eq!(changed.unwrap().name, "Other");
    let found = now_or_never(provider.resource(resource.id)).unwrap();
    assert_eq!(found.unwrap().name, "Other");
    let page = PageQuery::default();
    let resources = now_or_never(provider.list_resources(&page)).unwrap();
    assert_eq!(resources.unwrap().resources.len(), 1);

    let mut creation = ClientCreation::new("Web", ClientAuthMethod::SecretPost);
    creation.redirect_uris = vec![String::from("https://app.example.com/callback")];
    creation.resources = vec![resource.id];
    let created = now_or_never(provider.create_client(&creation)).unwrap();
    let client = created.unwrap().client;
    assert_eq!(client.resources, [resource.id]);
    let edit = ClientChanges {
        auth_method: Some(ClientAuthMethod::SecretBasic),
        resources: Some(Vec::new()),
        ..ClientChanges::default()
    };
    let changed = now_or_never(provider.change_client(client.client_id, &edit)).unwrap();
    let changed = changed.unwrap();
    assert_eq!(
        changed.token_endpoint_auth_method,
        ClientAuthMethod::SecretBasic
    );
    let found = now_or_never(provider.client(client.client_id)).unwrap();
    assert_eq!(found.unwrap(), changed);
    let rotated = now_or_never(provider.rotate_client_secret(client.client_id)).unwrap();
    let secret = rotated.unwrap().client_secret;
    assert!(secret.0.expose_secret().starts_with("pqo_"));
    let clients = now_or_never(provider.list_clients(&page)).unwrap();
    assert_eq!(clients.unwrap().clients.len(), 1);
    now_or_never(provider.delete_client(client.client_id))
        .unwrap()
        .unwrap();
    now_or_never(provider.delete_resource(resource.id))
        .unwrap()
        .unwrap();
    let gone = now_or_never(provider.delete_resource(resource.id)).unwrap();
    assert_eq!(gone.unwrap_err().code(), ErrorCode::NotFound);

    let events = world.provider_events();
    assert_eq!(events.len(), 7);
    assert!(events.iter().all(|event| event.actor == Actor::System));
}

#[test]
fn oap_11_with_no_provider_the_functions_give_unavailable() {
    let ports = TestPorts::new();
    let auth = pqauth_testkit::builder(&ports).unwrap().build().unwrap();
    let page = PageQuery::default();
    let refused = now_or_never(auth.oauth_provider().list_clients(&page)).unwrap();
    assert_eq!(refused.unwrap_err().code(), ErrorCode::Unavailable);
}

/// Builds with the configuration, and with the tokens feature if `tokens` is `true`.
fn problems(config: OAuthProviderConfig, tokens: bool) -> Vec<ConfigProblem> {
    let ports = TestPorts::new();
    let store = ports.store.clone();
    let mut builder = pqauth_testkit::builder(&ports)
        .unwrap()
        .feature(OAuthProviderFeature::new(config, store.clone()));
    if tokens {
        builder = builder.feature(TokensFeature::new(TokensConfig::new([]), store));
    }
    let built = builder.build();
    built.map_or_else(|error| error.problems().to_vec(), |_| Vec::new())
}

#[test]
fn oap_11_the_build_fails_with_no_tokens_feature() {
    let missing = ConfigProblem::MissingFeature {
        feature: FeatureId::OAuthProvider,
        necessary: FeatureId::Tokens,
    };
    assert_eq!(
        problems(OAuthProviderConfig::new("/authorize"), false),
        [missing]
    );
    assert_eq!(problems(OAuthProviderConfig::new("/authorize"), true), []);
}

#[test]
fn cry_3_oap_11_the_key_ring_must_have_the_version_of_the_pairwise_subjects() {
    let config = |version| OAuthProviderConfig::new("/authorize").subject_key_version(version);
    assert_eq!(problems(config(1), true), []);
    let missing = ConfigProblem::MissingKeyVersion {
        feature: FeatureId::OAuthProvider,
        setting: "subject_key_version",
        version: 7,
    };
    assert_eq!(problems(config(7), true), [missing]);
}
