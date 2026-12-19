//! The cryptographic suite of pqauth (CRY-1, CRY-2).
//!
//! This crate is the only crate that names algorithm crates. A feature tells
//! this crate the purpose. A feature never selects a primitive.
//!
//! No function of this crate reads the entropy of the operating system or the
//! clock. The caller gives the entropy source as a `&dyn Entropy`. The one
//! exception is `OsEntropy`, behind the feature `os-entropy`: a runtime crate
//! or an adapter gives it to the kernel as the entropy port (ARC-10, ADP-5).
//!
//! The module `password` is behind the feature `password`. Only the credentials
//! feature crate enables it. Thus an application with no passwords compiles no
//! password code (WS-3).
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
#[cfg(feature = "os-entropy")]
mod os_entropy;
#[cfg(feature = "password")]
pub mod password;
pub mod seal;
pub mod sig;
mod suite;
#[cfg(test)]
mod test_vectors;
pub mod token;

pub use ct::ct_eq;
pub use invalid::Invalid;
pub use keyring::{Keyring, KeyringError, MIN_ROOT_KEY_LEN, RootKey, generate_root_key};
#[cfg(feature = "os-entropy")]
pub use os_entropy::OsEntropy;
pub use suite::Suite;
