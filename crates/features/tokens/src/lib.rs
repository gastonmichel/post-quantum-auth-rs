//! ML-DSA tokens that a service verifies offline, and the keys that sign them (TOK-1, TOK-2,
//! TOK-5, CRY-4).
//!
//! Add the feature to the builder with [`TokensFeature::new`]. A client with a session gets a
//! token for one audience with `POST /v1/token`. A service gets the public keys with
//! `GET /v1/jwks` and verifies the token with `pqauth-jose`. Code of the application makes a
//! token for a service identity with [`Tokens::mint`].
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

mod api;
mod claims;
mod config;
mod feature;
mod issue;
mod keys;
pub mod store;
mod support;

pub use api::{AuthTokens, SignToken, Tokens};
pub use claims::{ClaimsError, ClaimsProvider, ClaimsRequest, REGISTERED_CLAIMS};
pub use config::{
    Audience, DEFAULT_LIFETIME, MAX_LIFETIME, MIN_LIFETIME, MIN_ROTATION_INTERVAL, TokensConfig,
};
pub use feature::TokensFeature;
pub use issue::{
    CreateToken, GetKeySet, GetWellKnownKeySet, KeySetOutput, TokenInput, TokenOutput,
};
pub use keys::{KEY_SET_LIFETIME, RETIRING_TIME};
pub use pqauth_core::keys::{SigningKeyInfo, SigningKeyState};

/// The `typ` of the token of `POST /v1/token` and of [`Tokens::mint`] (TOK-1, RFC 9068).
pub const ACCESS_TOKEN_TYPE: &str = "at+jwt";
