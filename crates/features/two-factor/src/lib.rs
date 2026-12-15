//! TOTP as a second factor and recovery codes for pqauth (TFA-1 to TFA-5, TFA-7, TFA-8).
//!
//! Add the feature to the builder with [`TwoFactor::new`]. The feature registers a sign-in
//! gate and the verifiers of its factors with the kernel (TFA-1). After a first factor of a
//! user with an active factor, the kernel asks for a TOTP code or a recovery code before it
//! issues a session.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod base32;
mod config;
pub mod enrollment;
mod factors;
mod feature;
mod import;
pub mod manage;
pub mod recovery;
pub mod store;
mod support;
pub mod totp;

pub use config::TwoFactorConfig;
pub use feature::TwoFactor;
pub use import::{ImportedTotp, MIN_IMPORTED_SECRET_LEN, TotpImport};
pub use support::SecretText;
