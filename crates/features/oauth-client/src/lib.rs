//! Sign-in with an OAuth 2 provider for pqauth (OAC-1 to OAC-8).
//!
//! Add the feature to the builder with [`OAuthClient::new`]. The crate has the generic
//! OAuth 2 engine and two built-in providers: [`GITHUB`] and [`DISCORD`]. A provider is a
//! constant [`ProviderDefinition`] (OAC-4). The OAuth 2 engine does not ask for the `openid`
//! scope, and it ignores an ID token (OAC-2). The module [`id_token`] verifies an ID token and
//! reads the key set of a provider (OAC-10).
//!
//! [`ProviderDefinition::oidc`] makes a provider of the generic `OpenID` Connect engine
//! (OAC-12). Its endpoints come from the discovery document of its issuer (OAC-11). The server
//! verifies the ID token of each sign-in. For a classical algorithm, give the verifier of
//! `interop-classical-jose` in [`OAuthClientConfig::classical_verifier`].
//!
//! The built-in `OpenID` Connect providers are data on top of this engine (OAC-13). They are
//! the constants [`GOOGLE`], [`GITLAB`] and [`APPLE`], and these constructors:
//!
//! - [`ProviderDefinition::microsoft`] and [`ProviderDefinition::entra_id`],
//! - [`ProviderDefinition::gitlab_server`],
//! - [`ProviderDefinition::auth0`], [`ProviderDefinition::okta`] and
//!   [`ProviderDefinition::keycloak`].
//!
//! Each one permits only RS256.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod apple;
mod callback;
mod client;
mod config;
pub mod discovery;
mod feature;
pub mod id_token;
pub mod id_token_sign_in;
pub mod identities;
mod profile;
mod provider;
pub mod start;
pub mod store;
mod support;
mod tokens;

pub use config::{OAuthClientConfig, ProviderConfig};
pub use feature::OAuthClient;
pub use profile::{Profile, standard_profile, subject};
pub use provider::{
    APPLE, ClientAuthentication, DISCORD, GITHUB, GITLAB, GOOGLE, MicrosoftAccounts,
    OidcDefinition, ProfileMapping, ProviderDefinition, ResponseMode,
};
pub use tokens::{ProviderToken, ProviderTokens};

/// The type of a client secret and of a provider token. An application names it to make a
/// [`ProviderConfig`].
pub use pqauth_types::Secret;
