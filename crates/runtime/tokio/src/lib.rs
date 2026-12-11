//! The tokio implementations of the ports of pqauth (ADP-6, ARC-10).
//!
//! [`TokioRuntime`] gives the clock, the timer, the spawner, the blocking
//! port and the entropy source of the operating system. An application on a
//! different executor implements the same small traits.
//!
//! The application gives `TokioRuntime::new()` to the `runtime` function of the builder.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

mod blocking;
mod clock;
mod spawner;
mod timer;

use std::sync::Arc;

use pqauth_core::Runtime;
use pqauth_core::ports::{Blocking, Clock, Entropy, Spawner, Timer};
use pqauth_crypto::OsEntropy;

pub use blocking::TokioBlocking;
pub use clock::SystemClock;
pub use spawner::TokioSpawner;
pub use timer::TokioTimer;

/// The ports of the tokio runtime (ADP-6).
#[derive(Clone)]
pub struct TokioRuntime {
    blocking: Arc<TokioBlocking>,
}

impl TokioRuntime {
    /// Makes the runtime. The cap of the blocking port is the count of
    /// processors that the operating system gives, with a minimum of one.
    #[must_use]
    pub fn new() -> Self {
        let cap = std::thread::available_parallelism().map_or(1, usize::from);
        Self::with_blocking_cap(cap)
    }

    /// Makes the runtime with `cap` blocking jobs at the same time, with a
    /// minimum of one. The cap makes sure that password hashing cannot use
    /// all of the blocking pool of tokio.
    #[must_use]
    pub fn with_blocking_cap(cap: usize) -> Self {
        Self {
            blocking: Arc::new(TokioBlocking::new(cap)),
        }
    }
}

impl Default for TokioRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl Runtime for TokioRuntime {
    fn clock(&self) -> Arc<dyn Clock> {
        Arc::new(SystemClock)
    }

    fn timer(&self) -> Arc<dyn Timer> {
        Arc::new(TokioTimer)
    }

    fn spawner(&self) -> Arc<dyn Spawner> {
        Arc::new(TokioSpawner)
    }

    fn blocking(&self) -> Arc<dyn Blocking> {
        self.blocking.clone()
    }

    fn entropy(&self) -> Arc<dyn Entropy> {
        Arc::new(OsEntropy)
    }
}
