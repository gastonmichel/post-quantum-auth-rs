//! Compact JWS with ML-DSA, AKP JWK and key sets, and a JWT verifier (CRY-8, TOK-3).
//!
//! A resource server can use this crate alone. The crate has dependencies only
//! on `pqauth-rt`, `pqauth-crypto`, `pqauth-codec`, `serde` and `serde_json`
//! (TOK-3).
//!
//! The crate knows only ML-DSA (CRY-8). The verifier gets the key only from
//! the key set that the caller gives, and it selects the key by `kid`. It
//! never reads a key or a key location from the token. No parser panics on
//! any input.
//!
//! The module [`resource`] is the helper for a resource server, for example an
//! MCP server (OAP-15).
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

mod alg;
mod error;
mod json;
mod jwk;
pub mod jws;
mod jwt;
pub mod resource;
#[cfg(test)]
mod test_support;

pub use alg::Alg;
pub use error::JoseError;
pub use json::parse_object;
pub use jwk::{KeySet, PublicJwk};
pub use jwt::{Claims, DEFAULT_CLOCK_SKEW, MAX_CLOCK_SKEW, Verifier, VerifierBuilder};
/// The clock port. A resource server implements it, thus it uses only this crate.
pub use pqauth_rt::Clock;
