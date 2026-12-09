//! Fakes for the unit tests. `pqauth-testkit` does not exist yet.

use std::sync::atomic::{AtomicU8, Ordering};

use pqauth_crypto::sig::{self, SigningKey};
use pqauth_rt::{Clock, Entropy, EntropyError};

/// An entropy source that gives a fixed sequence of bytes.
pub(crate) struct FakeEntropy(AtomicU8);

impl FakeEntropy {
    pub(crate) fn new(start: u8) -> Self {
        Self(AtomicU8::new(start))
    }
}

impl Entropy for FakeEntropy {
    fn fill(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
        for byte in dest {
            *byte = self.0.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }
}

/// A clock that always gives the same time, in seconds since the Unix epoch.
pub(crate) struct FixedClock(pub(crate) u64);

impl Clock for FixedClock {
    fn now(&self) -> core::time::Duration {
        core::time::Duration::from_secs(self.0)
    }
}

/// Makes a signing key from a fixed seed.
pub(crate) fn signing_key(start: u8) -> SigningKey {
    sig::generate(&FakeEntropy::new(start)).unwrap()
}
