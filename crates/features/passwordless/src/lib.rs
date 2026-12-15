//! Sign-in with an email link or an email code for pqauth (PWL-1, PWL-2, PWL-3).
//!
//! Add the feature to the builder with [`Passwordless::new`]. The session handoff
//! (PWL-7) is not in this crate yet.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

mod config;
pub mod email;
mod feature;
pub mod store;
mod support;

pub use config::PasswordlessConfig;
pub use feature::Passwordless;
pub use support::SecretText;
