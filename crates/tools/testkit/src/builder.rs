//! The test builder, the fake runtime, the fake store and the fixtures (QA-11).

use std::sync::Arc;

use pqauth_core::ports::{Blocking, Clock, Entropy, Spawner, Timer};
use pqauth_core::{Auth, AuthBuilder, BaseUrl, ConfigError, Runtime, WithStore};

use crate::{
    FakeClock, FakeEntropy, FakeHttpClient, FakeSpawner, InlineBlocking, MailOutbox,
    MemoryKeyValue, MemoryStore,
};

/// Values that do not change from one test to the next.
pub mod fixtures {
    use core::time::Duration;

    use pqauth_types::{Secret, Timestamp, UserId};

    /// The base URL of the test application.
    pub const BASE_URL: &str = "https://app.example";

    /// The start time of the fake clock: 2026-12-05T08:43:11.123456Z.
    pub const START: Duration = Duration::from_micros(1_796_460_191_123_456);

    /// The seed of the fake entropy source.
    pub const SEED: u64 = 0x5EED_0011;

    /// The root key of version 1: 32 bytes with the value 0x42.
    #[must_use]
    pub fn root_key() -> (u32, Secret<Vec<u8>>) {
        (1, Secret::new(vec![0x42; 32]))
    }

    /// The key ring with the root key of [`root_key`].
    ///
    /// # Panics
    ///
    /// Does not panic: the fixture key has 32 bytes.
    #[must_use]
    #[allow(clippy::expect_used)]
    pub fn keyring() -> pqauth_core::Keyring {
        pqauth_core::Keyring::new([root_key()]).expect("the fixture key is valid")
    }

    /// A user identifier that the fixture number `n` makes. The same `n` gives the same identifier.
    ///
    /// # Panics
    ///
    /// Does not panic: [`START`] is a valid time after the Unix epoch.
    #[must_use]
    #[allow(clippy::expect_used)]
    pub fn user_id(n: u8) -> UserId {
        let micros = i64::try_from(START.as_micros()).expect("START fits in i64");
        let created = Timestamp::from_unix_micros(micros).expect("START is a valid timestamp");
        UserId::new(created, [n; 10]).expect("START is after the Unix epoch")
    }
}

/// A runtime with the fake clock, the fake timer, the fake spawner, the inline blocking port
/// and the fake entropy source with the seed [`fixtures::SEED`].
#[derive(Clone)]
pub struct FakeRuntime {
    clock: FakeClock,
    spawner: FakeSpawner,
}

impl Runtime for FakeRuntime {
    fn clock(&self) -> Arc<dyn Clock> {
        Arc::new(self.clock.clone())
    }

    fn timer(&self) -> Arc<dyn Timer> {
        Arc::new(self.clock.timer())
    }

    fn spawner(&self) -> Arc<dyn Spawner> {
        Arc::new(self.spawner.clone())
    }

    fn blocking(&self) -> Arc<dyn Blocking> {
        Arc::new(InlineBlocking)
    }

    fn entropy(&self) -> Arc<dyn Entropy> {
        Arc::new(FakeEntropy::with_seed(fixtures::SEED))
    }
}

/// The fake ports of one test. The test keeps this value to move the clock and to read the outbox.
#[derive(Clone)]
pub struct TestPorts {
    /// The clock. The timer uses the same time.
    pub clock: FakeClock,
    /// The spawner.
    pub spawner: FakeSpawner,
    /// The mail outbox.
    pub outbox: MailOutbox,
    /// The HTTP client.
    pub http: FakeHttpClient,
    /// The kernel store in memory.
    pub store: MemoryStore,
}

impl TestPorts {
    /// Makes the fake ports, with the clock at [`fixtures::START`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            clock: FakeClock::new(fixtures::START),
            spawner: FakeSpawner::new(),
            outbox: MailOutbox::new(),
            http: FakeHttpClient::new(),
            store: MemoryStore::new(),
        }
    }

    /// Gives a runtime that uses the fake clock and the fake spawner.
    #[must_use]
    pub fn runtime(&self) -> FakeRuntime {
        FakeRuntime {
            clock: self.clock.clone(),
            spawner: self.spawner.clone(),
        }
    }

    /// Gives an entropy source with the seed [`fixtures::SEED`].
    #[must_use]
    pub fn entropy(&self) -> FakeEntropy {
        FakeEntropy::with_seed(fixtures::SEED)
    }
}

impl Default for TestPorts {
    fn default() -> Self {
        Self::new()
    }
}

/// Gives a builder with the fixtures and the fake ports of `ports`. The test can add more items.
///
/// The counter store is a [`MemoryKeyValue`] on the clock of `ports` (STO-8). The builder
/// does not do the sign-in method check. Thus a test can make an `Auth` value with no
/// feature (WS-3).
///
/// # Errors
///
/// Returns the error of [`AuthBuilder::base_url`]. The fixture base URL is valid.
pub fn builder(
    ports: &TestPorts,
) -> Result<AuthBuilder<BaseUrl, WithStore<MemoryStore>>, ConfigError> {
    Ok(Auth::builder_unchecked()
        .base_url(fixtures::BASE_URL)?
        .store(ports.store.clone())
        .keyring(fixtures::keyring())
        .runtime(ports.runtime())
        .entropy(ports.entropy())
        .mailer(ports.outbox.clone())
        .http_client(ports.http.clone())
        .key_value(MemoryKeyValue::new(Arc::new(ports.clock.clone()))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::time::Duration;

    #[test]
    fn qa_11_the_fake_runtime_uses_the_clock_and_the_spawner_of_the_test_ports() {
        let ports = TestPorts::new();
        let runtime = ports.runtime();
        ports.clock.advance(Duration::from_secs(3));
        assert_eq!(
            runtime.clock().now(),
            fixtures::START + Duration::from_secs(3)
        );
        runtime.spawner().spawn(Box::pin(async {}));
        assert_eq!(ports.spawner.pending(), 1);
    }

    #[test]
    fn qa_11_the_test_builder_makes_an_auth_value_with_the_fake_ports() {
        let ports = TestPorts::new();
        let auth = builder(&ports).unwrap().build().unwrap();
        assert_eq!(auth.clock().now(), fixtures::START);
        assert_eq!(auth.keyring().current_version(), fixtures::root_key().0);
        assert!(auth.http_client().is_some());
    }

    #[test]
    fn qa_11_the_user_fixture_gives_the_same_identifier_for_the_same_number() {
        assert_eq!(fixtures::user_id(1), fixtures::user_id(1));
        assert_ne!(fixtures::user_id(1), fixtures::user_id(2));
    }
}
