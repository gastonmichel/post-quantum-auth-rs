//! Sign-in with an email link or an email code for pqauth (PWL-1, PWL-2, PWL-3), the
//! session handoff (PWL-7), the step-up with an email link (SES-5), and the email code as a
//! second factor (TFA-6).
//!
//! Add the feature to the builder with [`Passwordless::new`].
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
pub mod handoff;
pub mod second_factor;
pub mod step_up;
pub mod store;
mod support;

pub use config::PasswordlessConfig;
pub use feature::Passwordless;
pub use support::SecretText;
