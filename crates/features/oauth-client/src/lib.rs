//! Sign-in with an OAuth 2 provider for pqauth (OAC-1 to OAC-8).
//!
//! Add the feature to the builder with [`OAuthClient::new`]. The crate has the generic
//! OAuth 2 engine and two built-in providers: [`GITHUB`] and [`DISCORD`]. A provider is a
//! constant [`ProviderDefinition`] (OAC-4). The engine does not ask for the `openid` scope,
//! and it ignores an ID token (OAC-2).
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
mod profile;
mod provider;
pub mod store;

pub use config::{OAuthClientConfig, ProviderConfig};
pub use profile::{Profile, standard_profile, subject};
pub use provider::{
    ClientAuthentication, DISCORD, GITHUB, ProfileMapping, ProviderDefinition, ResponseMode,
};
