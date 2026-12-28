//! The configuration and the contracts of the feature (ARC-4, ARC-5, ARC-10, CRY-3, OAC-4).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use std::sync::Arc;

use pqauth_core::ConfigProblem;
use pqauth_core::feature::FeatureId;
use pqauth_core::route::{RateClass, Requirement, check_routes};
use pqauth_core::{Auth, ErrorCode};
use pqauth_oauth_client::OAuthClient;
use pqauth_testkit::{MemoryKeyValue, TestPorts, fixtures};
use world::{Browser, World, config, run};

#[test]
fn oac_4_the_feature_is_complete_in_the_configuration_check() {
    let ports = TestPorts::new();
    let build = |with_client: bool, with_mailer: bool| {
        let mut builder = Auth::builder()
            .base_url(fixtures::BASE_URL)
            .unwrap()
            .store(ports.store.clone())
            .keyring(fixtures::keyring())
            .runtime(ports.runtime())
            .entropy(ports.entropy())
            .key_value(MemoryKeyValue::new(Arc::new(ports.clock.clone())))
            .feature(OAuthClient::new(config(), ports.store.clone()));
        if with_client {
            builder = builder.http_client(world::Idp::default());
        }
        if with_mailer {
            builder = builder.mailer(ports.outbox.clone());
        }
        builder.build()
    };
    let error = build(false, true).err().unwrap();
    let missing = ConfigProblem::MissingHttpClient {
        feature: FeatureId::OAuthClient,
    };
    assert!(error.problems().contains(&missing), "{error:?}");
    // OAC-5: the feature sends a notice for each link and each unlink.
    let error = build(true, false).err().unwrap();
    let missing = ConfigProblem::MissingMailer {
        feature: FeatureId::OAuthClient,
    };
    assert!(error.problems().contains(&missing), "{error:?}");
    // WS-3: a sign-in with a provider is a first factor.
    let result = build(true, true);
    assert!(result.is_ok(), "{:?}", result.err());
}

#[test]
fn oac_4_an_incorrect_provider_stops_the_configuration() {
    let ports = TestPorts::new();
    let mut config = config();
    config.providers[0].client_id.clear();
    let result = pqauth_testkit::builder(&ports)
        .unwrap()
        .http_client(world::Idp::default())
        .feature(OAuthClient::new(config, ports.store.clone()))
        .build();
    let error = result.err().unwrap();
    assert!(error.problems().iter().any(|problem| matches!(
        problem,
        ConfigProblem::SettingOutOfRange {
            feature: FeatureId::OAuthClient,
            ..
        }
    )));
}

#[test]
fn api_10_each_route_has_its_operation_its_limit_and_its_errors() {
    let world = World::new();
    assert_eq!(check_routes(world.auth.routes()), []);
    let routes: Vec<_> = world
        .auth
        .routes()
        .filter(|route| route.operation.as_str().starts_with("oauth_client."))
        .map(|route| {
            let name = route.operation.as_str().trim_start_matches("oauth_client.");
            (name, route.requires, route.rate_class)
        })
        .collect();
    assert_eq!(
        routes,
        [
            (
                "start_sign_in",
                Requirement::Anonymous,
                RateClass::Credential
            ),
            ("callback", Requirement::Anonymous, RateClass::Token),
            ("form_callback", Requirement::Anonymous, RateClass::Token),
            (
                "link_identity",
                Requirement::FreshSession,
                RateClass::Credential
            ),
            ("start_step_up", Requirement::Session, RateClass::Credential),
            ("list_identities", Requirement::Session, RateClass::Default),
            (
                "unlink_identity",
                Requirement::FreshSession,
                RateClass::Default
            ),
            // OAC-14: the sign-in with an ID token from the client.
            (
                "id_token_options",
                Requirement::Anonymous,
                RateClass::Credential
            ),
            (
                "id_token_sign_in",
                Requirement::Anonymous,
                RateClass::Credential
            ),
        ]
    );
    for route in world.auth.routes() {
        let doc = (route.describe)();
        if route.operation.as_str() == "oauth_client.unlink_identity" {
            assert!(doc.errors.contains(&ErrorCode::LastSignInMethod));
        }
    }
}

#[test]
fn cry_3_the_key_status_counts_the_rows_with_a_sealed_token() {
    let world = World::new();
    let rows = || run(world.auth.key_status()).unwrap()[0].rows;
    assert_eq!(rows(), 0);
    world.github_with(5, "octo@example.com", true);
    let mut browser = Browser::default();
    // A flow row also has a sealed value: the verifier.
    let sent = browser.start(&world, "github");
    assert_eq!(rows(), 1);
    browser.come_back(&world, "github", sent.get("state"));
    assert_eq!(rows(), 2);
}

#[test]
fn arc_5_ses_11_the_feature_registers_a_lock_that_keeps_the_identities() {
    let world = World::new();
    world.github_with(5, "octo@example.com", true);
    Browser::default().sign_in(&world, "github");
    let row = world.identity("github", "5").unwrap();
    let cx = pqauth_core::Cx::system(&world.auth);
    let locks = world.auth.contracts().credential_locks();
    assert_eq!(locks.len(), 1);
    run(locks[0].lock(&cx, row.user_id)).unwrap();
    assert_eq!(world.identity("github", "5"), Some(row));
}
