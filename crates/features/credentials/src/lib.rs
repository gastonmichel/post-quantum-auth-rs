//! Password sign-up, password sign-in, email verification and password reset for pqauth.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod policy;
pub mod store;
