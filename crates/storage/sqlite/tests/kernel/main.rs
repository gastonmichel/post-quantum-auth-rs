//! Tests of the SQLite store on a database in memory or in a temporary file (QA-3, QA-12).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    unreachable_pub,
    missing_docs
)]

mod conformance;
mod counter_conformance;
mod migrations;
mod purge;
mod scenarios;
mod support;
