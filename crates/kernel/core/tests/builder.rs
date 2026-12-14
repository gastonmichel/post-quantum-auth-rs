//! The tests of the builder and of the `Auth` handle (ARC-10, POL-7, ARC-3).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod support;

use pqauth_core::ports::Entropy;
use pqauth_core::{Auth, AuthBuilder, BaseUrl, ConfigProblem, WithStore};
use pqauth_testkit::{FakeEntropy, MemoryKeyValue, MemoryStore, TestPorts, fixtures};
use pqauth_types::Secret;
use support::{MailFeature, NoDescriptionFeature};

/// A builder with all the necessary items except the root key.
fn without_key(ports: &TestPorts) -> AuthBuilder<BaseUrl, WithStore<MemoryStore>> {
    Auth::builder_unchecked()
        .base_url(fixtures::BASE_URL)
        .unwrap()
        .store(MemoryStore::new())
        .runtime(ports.runtime())
        .entropy(ports.entropy())
        .key_value(counters(ports))
}

/// The counter store of a test (STO-8).
fn counters(ports: &TestPorts) -> MemoryKeyValue {
    MemoryKeyValue::new(std::sync::Arc::new(ports.clock.clone()))
}

fn problems(builder: AuthBuilder<BaseUrl, WithStore<MemoryStore>>) -> Vec<ConfigProblem> {
    match builder.build() {
        Ok(_) => panic!("the builder accepted an incorrect configuration"),
        Err(error) => error.problems().to_vec(),
    }
}

#[test]
fn pol_7_build_fails_with_no_root_key() {
    let ports = TestPorts::new();
    assert_eq!(problems(without_key(&ports)), [ConfigProblem::NoRootKey]);
}

#[test]
fn arc_10_the_test_builder_makes_an_auth_value_with_the_fake_ports() {
    let ports = TestPorts::new();
    let auth = pqauth_testkit::builder(&ports).unwrap().build().unwrap();
    assert_eq!(auth.base_url().as_str(), fixtures::BASE_URL);
    assert_eq!(auth.keyring().current_version(), 1);
    assert_eq!(auth.clock().now(), fixtures::START);
    ports.clock.advance(core::time::Duration::from_secs(1));
    assert_eq!(
        auth.clock().now(),
        fixtures::START + core::time::Duration::from_secs(1)
    );
    assert!(auth.mailer().is_some());
    let copy = auth.clone();
    assert_eq!(copy.base_url(), auth.base_url());
}

#[test]
fn arc_10_build_fails_for_a_root_key_that_is_shorter_than_32_bytes() {
    let short = pqauth_core::Keyring::new([
        (2, Secret::new(vec![7_u8; 31])),
        (1, fixtures::root_key().1),
    ]);
    assert_eq!(
        short.unwrap_err(),
        pqauth_core::KeyringError::KeyTooShort { version: 2 }
    );
}

#[test]
fn arc_10_build_fails_for_two_root_keys_with_the_same_version() {
    let duplicate = pqauth_core::Keyring::new([fixtures::root_key(), fixtures::root_key()]);
    assert_eq!(
        duplicate.unwrap_err(),
        pqauth_core::KeyringError::DuplicateVersion { version: 1 }
    );
}

#[test]
fn arc_10_the_builder_takes_a_keyring_of_root_keys() {
    let ports = TestPorts::new();
    let key = "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI";
    let keyring = pqauth_core::Keyring::new([
        pqauth_core::RootKey::from_base64url(3, key).unwrap(),
        pqauth_core::RootKey::from_base64url(2, key).unwrap(),
    ])
    .unwrap();
    let auth = without_key(&ports).keyring(keyring).build().unwrap();
    assert_eq!(auth.keyring().current_version(), 3);
}

#[test]
fn arc_10_build_fails_for_an_http_base_url_that_is_not_localhost() {
    let ports = TestPorts::new();
    let builder = Auth::builder_unchecked()
        .base_url("http://app.example")
        .unwrap()
        .store(MemoryStore::new())
        .runtime(ports.runtime())
        .entropy(ports.entropy())
        .keyring(fixtures::keyring())
        .key_value(counters(&ports));
    assert_eq!(problems(builder), [ConfigProblem::InsecureBaseUrl]);
}

#[test]
fn arc_10_an_http_base_url_on_localhost_is_valid() {
    let ports = TestPorts::new();
    let auth = Auth::builder_unchecked()
        .base_url("http://localhost:3000")
        .unwrap()
        .store(MemoryStore::new())
        .runtime(ports.runtime())
        .entropy(ports.entropy())
        .keyring(fixtures::keyring())
        .key_value(counters(&ports))
        .build()
        .unwrap();
    assert_eq!(auth.base_url().as_str(), "http://localhost:3000");
}

#[test]
fn arc_10_a_base_url_that_is_not_an_origin_fails_at_once() {
    let result = Auth::builder_unchecked().base_url("https://app.example/path");
    assert!(matches!(
        result.map(|_| ()).map_err(|error| error.problems().to_vec()),
        Err(problems) if problems == [ConfigProblem::MalformedBaseUrl]
    ));
}

#[test]
fn arc_10_build_fails_for_a_feature_that_must_have_a_mailer_when_no_mailer_is_configured() {
    let ports = TestPorts::new();
    let builder = without_key(&ports)
        .keyring(fixtures::keyring())
        .feature(MailFeature);
    assert_eq!(
        problems(builder),
        [ConfigProblem::MissingMailer {
            feature: pqauth_core::feature::FeatureId::Credentials,
        }]
    );
}

#[test]
fn arc_10_the_runtime_gives_the_entropy_source() {
    let ports = TestPorts::new();
    let auth = Auth::builder_unchecked()
        .base_url(fixtures::BASE_URL)
        .unwrap()
        .store(MemoryStore::new())
        .keyring(fixtures::keyring())
        .runtime(ports.runtime())
        .key_value(counters(&ports))
        .build()
        .unwrap();
    let mut from_auth = [0_u8; 16];
    auth.entropy().fill(&mut from_auth).unwrap();
    let mut expected = [0_u8; 16];
    ports.entropy().fill(&mut expected).unwrap();
    assert_eq!(from_auth, expected);
}

#[test]
fn arc_10_the_entropy_function_replaces_the_source_of_the_runtime() {
    let ports = TestPorts::new();
    let auth = without_key(&ports)
        .keyring(fixtures::keyring())
        .entropy(FakeEntropy::with_seed(7))
        .build()
        .unwrap();
    let mut from_auth = [0_u8; 16];
    auth.entropy().fill(&mut from_auth).unwrap();
    let mut expected = [0_u8; 16];
    FakeEntropy::with_seed(7).fill(&mut expected).unwrap();
    assert_eq!(from_auth, expected);
}

#[test]
fn arc_10_build_fails_with_no_runtime_and_no_entropy_source() {
    let builder = Auth::builder_unchecked()
        .base_url(fixtures::BASE_URL)
        .unwrap()
        .store(MemoryStore::new())
        .keyring(fixtures::keyring())
        .key_value(counters(&TestPorts::new()));
    assert_eq!(
        problems(builder),
        [ConfigProblem::MissingRuntime, ConfigProblem::MissingEntropy]
    );
}

#[test]
fn arc_10_build_reports_every_problem_together() {
    let builder = Auth::builder_unchecked()
        .base_url("http://app.example")
        .unwrap()
        .store(MemoryStore::new())
        .feature(MailFeature);
    let found = problems(builder);
    for expected in [
        ConfigProblem::NoRootKey,
        ConfigProblem::InsecureBaseUrl,
        ConfigProblem::MissingRuntime,
        ConfigProblem::MissingEntropy,
        ConfigProblem::NoCounterStore,
        ConfigProblem::MissingMailer {
            feature: pqauth_core::feature::FeatureId::Credentials,
        },
    ] {
        assert!(
            found.contains(&expected),
            "{expected:?} is not in {found:?}"
        );
    }
    assert_eq!(found.len(), 6);
}

#[test]
fn api_10_build_fails_when_a_route_has_no_description() {
    let ports = TestPorts::new();
    let builder = pqauth_testkit::builder(&ports)
        .unwrap()
        .feature(NoDescriptionFeature);
    assert_eq!(
        problems(builder),
        [ConfigProblem::Route(
            pqauth_core::route::RouteProblem::NoDescription {
                method: pqauth_core::route::Method::Post,
                path: "/v1/undescribed",
            }
        )]
    );
}

#[test]
fn arc_10_the_error_of_build_names_each_problem() {
    let builder = Auth::builder_unchecked()
        .base_url("http://app.example")
        .unwrap()
        .store(MemoryStore::new());
    let text = builder.build().map(|_| ()).unwrap_err().to_string();
    assert!(text.contains("no root key"), "{text}");
    assert!(text.contains("localhost"), "{text}");
}

#[test]
fn sto_8_build_fails_when_the_application_selects_no_counter_store() {
    let ports = TestPorts::new();
    let builder = Auth::builder_unchecked()
        .base_url(fixtures::BASE_URL)
        .unwrap()
        .store(MemoryStore::new())
        .runtime(ports.runtime())
        .keyring(fixtures::keyring());
    assert_eq!(problems(builder), [ConfigProblem::NoCounterStore]);
    let text = ConfigProblem::NoCounterStore.to_string();
    assert!(text.contains("counter store"), "{text}");
}

/// What the builder gave to a SQL counter store at build.
type Given = std::sync::Arc<std::sync::Mutex<Option<(core::time::Duration, [u8; 8])>>>;

/// A SQL counter store that records the clock time and the entropy that it gets.
struct RecordingCounters(Given);

impl pqauth_core::SqlCounters for RecordingCounters {
    fn into_key_value(
        self: Box<Self>,
        clock: std::sync::Arc<dyn pqauth_core::ports::Clock>,
        entropy: std::sync::Arc<dyn Entropy>,
    ) -> std::sync::Arc<dyn pqauth_core::ports::KeyValue> {
        let mut bytes = [0_u8; 8];
        entropy.fill(&mut bytes).unwrap();
        *self.0.lock().unwrap() = Some((clock.now(), bytes));
        std::sync::Arc::new(MemoryKeyValue::new(clock))
    }
}

fn without_counters(ports: &TestPorts) -> AuthBuilder<BaseUrl, WithStore<MemoryStore>> {
    Auth::builder_unchecked()
        .base_url(fixtures::BASE_URL)
        .unwrap()
        .store(MemoryStore::new())
        .runtime(ports.runtime())
        .keyring(fixtures::keyring())
}

#[test]
fn sto_8_counters_sql_gets_the_clock_and_the_entropy_source_of_the_runtime() {
    let ports = TestPorts::new();
    let given = Given::default();
    let auth = without_counters(&ports)
        .counters_sql(RecordingCounters(given.clone()))
        .build()
        .unwrap();
    assert!(auth.key_value().is_some());
    let mut expected = [0_u8; 8];
    ports.entropy().fill(&mut expected).unwrap();
    assert_eq!(*given.lock().unwrap(), Some((fixtures::START, expected)));
}

#[test]
fn sto_8_the_last_selection_of_a_counter_store_applies() {
    let ports = TestPorts::new();
    let given = Given::default();
    without_counters(&ports)
        .counters_sql(RecordingCounters(given.clone()))
        .key_value(counters(&ports))
        .build()
        .unwrap();
    assert_eq!(*given.lock().unwrap(), None);
    without_counters(&ports)
        .key_value(counters(&ports))
        .counters_sql(RecordingCounters(given.clone()))
        .build()
        .unwrap();
    assert!(given.lock().unwrap().is_some());
}

/// A change of the default limits.
type LimitChange = fn(&mut pqauth_core::limits::RateLimits);

#[test]
fn arc_7_a_limit_with_a_maximum_of_0_or_a_window_of_0_is_a_configuration_error() {
    use core::time::Duration;
    use pqauth_core::limits::{Limit, RateLimits};
    let zero_max = |limits: &mut RateLimits| limits.send = Limit::new(0, Duration::from_mins(1));
    let zero_window = |limits: &mut RateLimits| limits.recipient = Limit::new(3, Duration::ZERO);
    let zero_failures = |limits: &mut RateLimits| limits.lock.failures = 0;
    let zero_lock_window = |limits: &mut RateLimits| limits.lock.window = Duration::ZERO;
    let cases: [(LimitChange, &str); 4] = [
        (zero_max, "send"),
        (zero_window, "recipient"),
        (zero_failures, "lock"),
        (zero_lock_window, "lock"),
    ];
    for (change, name) in cases {
        let ports = TestPorts::new();
        let mut limits = RateLimits::default();
        change(&mut limits);
        let builder = pqauth_testkit::builder(&ports).unwrap().rate_limits(limits);
        assert_eq!(
            problems(builder),
            [ConfigProblem::ZeroLimit { limit: name }]
        );
    }
    let ports = TestPorts::new();
    let builder = pqauth_testkit::builder(&ports)
        .unwrap()
        .rate_limits(RateLimits::default());
    assert!(builder.build().is_ok());
}

#[test]
fn arc_7_a_lock_duration_of_0_is_a_configuration_error() {
    use core::time::Duration;
    use pqauth_core::limits::RateLimits;
    let ports = TestPorts::new();
    let mut limits = RateLimits::default();
    limits.lock.duration = Duration::ZERO;
    let builder = pqauth_testkit::builder(&ports).unwrap().rate_limits(limits);
    assert_eq!(
        problems(builder),
        [ConfigProblem::ZeroLimit { limit: "lock" }]
    );
    // A lock with each value at 0 gives one problem.
    let ports = TestPorts::new();
    let mut limits = RateLimits::default();
    limits.lock.failures = 0;
    limits.lock.window = Duration::ZERO;
    limits.lock.duration = Duration::ZERO;
    let builder = pqauth_testkit::builder(&ports).unwrap().rate_limits(limits);
    assert_eq!(
        problems(builder),
        [ConfigProblem::ZeroLimit { limit: "lock" }]
    );
}
