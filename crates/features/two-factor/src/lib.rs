//! TOTP as a second factor and recovery codes for pqauth (TFA-1 to TFA-4, TFA-7, TFA-8).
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
pub mod recovery;
pub mod store;
pub mod totp;
