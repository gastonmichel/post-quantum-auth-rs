//! Tests of the SQLite store on a database in memory or in a temporary file (QA-3, QA-12).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    unreachable_pub,
    missing_docs
)]

#[cfg(feature = "admin")]
mod admin_conformance;
#[cfg(feature = "admin")]
mod admin_races;
#[cfg(feature = "api-keys")]
mod api_keys;
// The conformance suite runs the cases of `CredentialStore` only with the credentials
// feature on. The scenarios also run only with the feature (STO-2).
mod conformance;
// The provider examines the tokens feature, and an administrator uses a second factor (STO-2).
#[cfg(all(
    feature = "admin",
    feature = "credentials",
    feature = "oauth-provider",
    feature = "tokens",
    feature = "two-factor"
))]
mod corrupt_rows;
mod counter_conformance;
#[cfg(feature = "credentials")]
mod credential_races;
mod lists;
mod migrations;
// The scenarios of the passwordless feature run only with that feature (STO-2).
#[cfg(feature = "oauth-client")]
mod oauth_client;
#[cfg(feature = "oauth-client")]
mod oauth_client_scenarios;
#[cfg(feature = "oauth-provider")]
mod oauth_provider;
#[cfg(feature = "organizations")]
mod organization_races;
#[cfg(feature = "organizations")]
mod organizations;
#[cfg(feature = "organizations")]
mod organizations_conformance;
#[cfg(feature = "passkeys")]
mod passkeys;
#[cfg(feature = "passkeys")]
mod passkeys_scenarios;
#[cfg(feature = "passwordless")]
mod passwordless;
#[cfg(feature = "passwordless")]
mod passwordless_scenarios;
mod profile;
mod purge;
mod races;
#[cfg(feature = "credentials")]
mod scenarios;
mod support;
#[cfg(feature = "tokens")]
mod tokens;
#[cfg(feature = "two-factor")]
mod two_factor;
