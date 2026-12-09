//! Identifiers, newtypes, timestamps, secrets and error codes of pqauth.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

mod timestamp;

pub use timestamp::{Timestamp, TimestampError};

#[cfg(test)]
mod test_rng;
