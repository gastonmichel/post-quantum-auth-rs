//! Tests of the Postgres store against the server of `cargo xtask test` (QA-12, QA-16).
//! These tests do not skip. Run them with `cargo xtask test` in the Nix flake shell.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    unreachable_pub,
    missing_docs
)]

#[cfg(feature = "admin")]
mod admin;
#[cfg(feature = "admin")]
mod admin_conformance;
#[cfg(feature = "api-keys")]
mod api_keys;
// The conformance suite runs the cases of `CredentialStore` only with the credentials
// feature on. The scenarios also run only with the feature (STO-2).
mod conformance;
mod counter_conformance;
#[cfg(feature = "credentials")]
mod credentials;
mod deletion;
#[cfg(feature = "passwordless")]
mod handoff;
mod maintenance;
mod migrations;
// The scenarios of the passwordless feature run only with that feature (STO-2).
#[cfg(feature = "organizations")]
mod invitations;
#[cfg(feature = "oauth-provider")]
mod oauth_authorization;
#[cfg(feature = "oauth-client")]
mod oauth_client_scenarios;
#[cfg(feature = "oauth-provider")]
mod oauth_provider;
#[cfg(feature = "organizations")]
mod organizations;
#[cfg(feature = "organizations")]
mod organizations_conformance;
#[cfg(feature = "passkeys")]
mod passkeys;
#[cfg(feature = "passkeys")]
mod passkeys_scenarios;
#[cfg(feature = "passwordless")]
mod passwordless_scenarios;
mod profile;
mod purge;
#[cfg(feature = "credentials")]
mod scenarios;
mod support;
#[cfg(feature = "tokens")]
mod tokens;
#[cfg(all(feature = "credentials", feature = "two-factor"))]
mod two_factor;
mod user_lock;
