//! The test Worker of pqauth (QA-3, QA-16).
//!
//! `cargo xtask test-workers` builds this crate for `wasm32-unknown-unknown` and starts it in the
//! local Workers runtime. The Worker gives the names of its tests at `/tests`, and it runs the
//! test `<name>` at `/tests/<name>`. Each test has its own D1 database. On the
//! real service, all the tests have one database, and `/clean` removes its tables.
//!
//! The module `prototype` shows how three batches of the SQLite store can run on D1. It is test
//! code. It is not the D1 store, because the design of that store is an open decision.
//!
//! A native build has only the lists of the SQL files, the check of the secret and their unit
//! tests.

pub mod access;
pub mod migrations;
pub mod sql_files;

#[cfg(target_arch = "wasm32")]
mod applied;
#[cfg(target_arch = "wasm32")]
mod batches;
#[cfg(target_arch = "wasm32")]
mod check;
#[cfg(target_arch = "wasm32")]
mod database;
#[cfg(target_arch = "wasm32")]
mod facts;
#[cfg(target_arch = "wasm32")]
mod object;
#[cfg(target_arch = "wasm32")]
mod prototype;
#[cfg(target_arch = "wasm32")]
mod races;
#[cfg(target_arch = "wasm32")]
mod seed;
#[cfg(target_arch = "wasm32")]
mod serve;
#[cfg(target_arch = "wasm32")]
mod service;
