//! Sign-in with an email link or an email code for pqauth (PWL-1, PWL-2, PWL-3).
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
