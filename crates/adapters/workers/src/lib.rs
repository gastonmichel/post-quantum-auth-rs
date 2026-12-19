//! The Cloudflare Workers adapter of pqauth (ADP-5).
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

#[cfg(any(target_arch = "wasm32", test))]
mod address;
