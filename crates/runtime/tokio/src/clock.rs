//! The clock of the operating system (ARC-3, ADP-6).

use core::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use pqauth_core::ports::Clock;

/// The system clock. A time before the Unix epoch gives zero.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Duration {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
    }
}
