//! Passkeys for pqauth: a small WebAuthn relying party that asks for ML-DSA credentials first
//! (PKY-1 to PKY-8).
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod store;
