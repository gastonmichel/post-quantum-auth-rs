//! The domain, the ports, the operations and the sessions of pqauth.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod mail;
pub mod ports;
