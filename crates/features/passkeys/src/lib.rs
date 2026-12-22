//! The WebAuthn relying party of pqauth for ML-DSA passkeys (PKY-1).
//!
//! This crate parses and checks the items of the two ceremonies. The functions are pure: they
//! read no clock, no entropy and no store.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod assertion;
pub mod attestation_object;
pub mod authenticator_data;
pub mod client_data;
pub mod cose_key;
mod error;

pub use error::PasskeyError;

/// The two ceremonies of WebAuthn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ceremony {
    /// Registration: the authenticator creates a credential (`webauthn.create`).
    Registration,
    /// Authentication: the authenticator signs an assertion (`webauthn.get`).
    Assertion,
}
