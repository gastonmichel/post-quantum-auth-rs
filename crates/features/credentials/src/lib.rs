//! Password sign-up, password sign-in, email verification and password reset for pqauth.
//!
//! This milestone has sign-up (CRD-1) and email verification (CRD-4). Add the feature
//! to the builder with [`Credentials::new`].
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod change;
mod config;
pub mod email_change;
mod feature;
mod links;
pub mod policy;
pub mod reset;
pub mod sign_in;
pub mod sign_up;
mod sign_up_link;
mod step_up;
pub mod store;
mod support;
pub mod verification_request;
pub mod verify;

pub use config::CredentialsConfig;
pub use feature::Credentials;
pub use support::SecretText;
