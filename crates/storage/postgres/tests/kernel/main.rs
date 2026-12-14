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

// The conformance suite and the scenarios also run the cases of `CredentialStore` (STO-2).
#[cfg(feature = "credentials")]
mod conformance;
mod counter_conformance;
mod deletion;
mod maintenance;
mod migrations;
mod purge;
#[cfg(feature = "credentials")]
mod scenarios;
mod support;
