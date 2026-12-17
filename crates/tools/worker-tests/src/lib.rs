//! The test Worker of pqauth (QA-3, QA-16).
//!
//! `cargo xtask test-workers` builds this crate for `wasm32-unknown-unknown` and starts it in the
//! local Workers runtime. The Worker gives the names of its tests at `/tests`, and it runs the
//! test `<name>` at `/tests/<name>`. Each test has its own D1 database. On the
//! real service, all the tests have one database, and `/clean` removes its tables.
//!
//! The module `prototype` shows how three batches of the SQLite store can run on D1. It is test
//! code. The D1 store is `pqauth-store-d1`, and it runs the lists of the SQLite store (STO-3).
//!
//! Seven modules run the conformance suite on the D1 store: `kernel_cases`, `counter_cases`,
//! `credential_cases`, `two_factor`, `oauth_client`, `organizations` and `passwordless`. The module
//! `kernel` has their fixtures. The modules `kernel_races` and `credential_races` have the calls of
//! the functions at the same time, and the module `lists` has the tests of the lists. The D1 store
//! has the kernel group, the credentials group, the passwordless group, the two-factor group, the
//! group of the sign-in with a provider, and the group of the organizations and the invitations at
//! this time. Issue 209 has the remaining groups.
//!
//! A native build has only the lists of the SQL files, the check of the secret and their unit
//! tests.

// A native build does not use the conformance suite. See the manifest.
#[cfg(not(target_arch = "wasm32"))]
use pqauth_testkit as _;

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
mod counter_cases;
#[cfg(target_arch = "wasm32")]
mod credential_cases;
#[cfg(target_arch = "wasm32")]
mod credential_races;
#[cfg(target_arch = "wasm32")]
mod database;
#[cfg(target_arch = "wasm32")]
mod facts;
#[cfg(target_arch = "wasm32")]
mod kernel;
#[cfg(target_arch = "wasm32")]
mod kernel_cases;
#[cfg(target_arch = "wasm32")]
mod kernel_races;
#[cfg(target_arch = "wasm32")]
mod lists;
#[cfg(target_arch = "wasm32")]
mod oauth_client;
#[cfg(target_arch = "wasm32")]
mod object;
#[cfg(target_arch = "wasm32")]
mod organizations;
#[cfg(target_arch = "wasm32")]
mod passwordless;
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
#[cfg(target_arch = "wasm32")]
mod two_factor;
