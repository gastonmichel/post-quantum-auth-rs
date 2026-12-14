//! Tests of the SQLite store on a database in memory or in a temporary file (QA-3, QA-12).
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
mod migrations;
mod purge;
#[cfg(feature = "credentials")]
mod scenarios;
mod support;
