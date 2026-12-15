//! The configuration of the credentials feature in the builder (ARC-10, CRD-7, API-10).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use pqauth_core::feature::FeatureId;
use pqauth_core::route::check_routes;
use pqauth_core::{ConfigProblem, ConfigWarning};
use pqauth_credentials::{Credentials, CredentialsConfig};
use pqauth_testkit::TestPorts;

fn feature(ports: &TestPorts) -> Credentials {
    Credentials::new(CredentialsConfig::default(), ports.store.clone())
}

#[test]
fn crd_7_the_builder_warns_when_the_credentials_feature_has_no_breach_checker() {
    let ports = TestPorts::new();
    let auth = pqauth_testkit::builder(&ports)
        .unwrap()
        .feature(feature(&ports))
        .build()
        .unwrap();
    assert!(auth.warnings().contains(&ConfigWarning::NoBreachChecker));
}

#[test]
fn arc_10_the_credentials_feature_needs_the_mailer() {
    let ports = TestPorts::new();
    let result = pqauth_core::Auth::builder()
        .base_url(pqauth_testkit::fixtures::BASE_URL)
        .unwrap()
        .store(ports.store.clone())
        .keyring(pqauth_testkit::fixtures::keyring())
        .runtime(ports.runtime())
        .entropy(ports.entropy())
        .feature(feature(&ports))
        .build();
    let error = result.err().unwrap();
    assert!(error.problems().contains(&ConfigProblem::MissingMailer {
        feature: FeatureId::Credentials
    }));
}

#[test]
fn api_10_each_route_of_the_credentials_feature_has_a_description() {
    let ports = TestPorts::new();
    let auth = pqauth_testkit::builder(&ports)
        .unwrap()
        .no_breach_check()
        .feature(feature(&ports))
        .build()
        .unwrap();
    let paths: Vec<&str> = auth.routes().map(|route| route.path).collect();
    assert!(paths.contains(&"/v1/sign-up/password"));
    assert!(paths.contains(&"/v1/email/verify"));
    assert_eq!(check_routes(auth.routes()), []);
}

/// Writes a user with the number `n` and a password with the pepper version `pepper_version`.
fn password_user(ports: &TestPorts, n: u8, pepper_version: Option<u32>) {
    use pqauth_credentials::store::{CredentialStore as _, StoredPassword};
    let created = pqauth_types::Timestamp::from_unix_micros(1_796_460_191_000_000).unwrap();
    let user = pqauth_core::user::User {
        id: pqauth_testkit::fixtures::user_id(n),
        email: Some(pqauth_types::Email::new(format!("user{n}@example.com"))),
        email_verified_at: None,
        name: None,
    };
    let password = StoredPassword {
        hash: pqauth_crypto::password::PasswordHash::from_phc(
            "$argon2id$v=19$m=8,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo",
        ),
        pepper_version,
        reset_required_at: None,
        updated_at: created,
    };
    let write = ports
        .store
        .create_user_with_password(&user, &password, created);
    pqauth_testkit::now_or_never(write).unwrap().unwrap();
}

#[test]
fn cry_3_cry_9_key_status_counts_the_password_rows_of_each_pepper_version() {
    let ports = TestPorts::new();
    password_user(&ports, 1, Some(3));
    password_user(&ports, 2, Some(3));
    password_user(&ports, 3, None);
    let keyring = pqauth_core::Keyring::new(
        [3_u8, 4].map(|v| (u32::from(v), pqauth_types::Secret::new(vec![v; 32]))),
    )
    .unwrap();
    let auth = pqauth_testkit::builder(&ports)
        .unwrap()
        .keyring(keyring)
        .no_breach_check()
        .feature(feature(&ports))
        .build()
        .unwrap();
    let statuses = pqauth_testkit::now_or_never(auth.key_status())
        .unwrap()
        .unwrap();
    let rows: Vec<(u32, u64)> = statuses.iter().map(|s| (s.version, s.rows)).collect();
    assert_eq!(rows, [(3, 2), (4, 0)]);
}

#[test]
fn arc_5_the_credentials_feature_holds_a_first_factor() {
    use pqauth_core::feature::Feature as _;
    let ports = TestPorts::new();
    assert!(feature(&ports).holds_first_factor());
}
