//! The migration runner of pqauth and the rules that all SQL store crates share (STO-7).
//!
//! This crate has no database driver and no SQL statement. Each store crate gives
//! the runner a small [`MigrationDriver`] and its embedded [`Migration`] files.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod counters;
mod migration;
pub mod rules;
mod runner;

pub use migration::{Applied, Migration, MigrationError, plan};
pub use runner::{MigrationDriver, check, migrate};
