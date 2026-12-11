//! The cryptographic suite of pqauth (CRY-1, CRY-2).
//!
//! This crate is the only crate that names algorithm crates. A feature tells
//! this crate the purpose. A feature never selects a primitive.
//!
//! No function of this crate reads the entropy of the operating system or the
//! clock. The caller gives the entropy source as a `&dyn Entropy`.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

mod aead;
mod backend;
mod ct;
pub mod digest;
mod invalid;
mod keyring;
pub mod mac;
pub mod password;
pub mod seal;
pub mod sig;
mod suite;
#[cfg(test)]
mod test_vectors;
pub mod token;

pub use ct::ct_eq;
pub use invalid::Invalid;
pub use keyring::{Keyring, KeyringError, MIN_ROOT_KEY_LEN, RootKey};
pub use suite::Suite;
