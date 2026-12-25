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
//! These modules run the conformance suite on the D1 store: `admin`, `kernel_cases`,
//! `counter_cases`, `credential_cases`, `two_factor`, `oauth_client`, `oauth_provider`,
//! `organizations`, `passkeys`, `passwordless`, `tokens` and `api_keys`. The module `kernel` has their
//! fixtures. The modules `kernel_races` and `credential_races` have the calls of the functions at
//! the same time, and the module `lists` has the tests of the lists. The module `runner` has the
//! tests of the migration runner. The D1 store has all
//! the groups of the SQLite store. The module `passkey_scenarios` runs the scenarios of the passkeys
//! on the D1 store (QA-4).
//!
//! The modules `adapter`, `adapter_ports`, `adapter_fetch`, `adapter_mail` and `adapter_send_email`
//! have the tests of the Workers adapter `pqauth-workers`. The module `adapter_scenarios` runs the
//! scenarios of all the adapters through it (QA-4). The module `stub` has the fakes of the functions of the runtime.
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
mod adapter;
#[cfg(target_arch = "wasm32")]
mod adapter_fetch;
#[cfg(target_arch = "wasm32")]
mod adapter_mail;
#[cfg(target_arch = "wasm32")]
mod adapter_ports;
#[cfg(target_arch = "wasm32")]
mod adapter_scenarios;
#[cfg(target_arch = "wasm32")]
mod adapter_send_email;
#[cfg(target_arch = "wasm32")]
mod admin;
#[cfg(target_arch = "wasm32")]
mod api_keys;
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
mod oauth_provider;
#[cfg(target_arch = "wasm32")]
mod object;
#[cfg(target_arch = "wasm32")]
mod organizations;
#[cfg(target_arch = "wasm32")]
mod passkey_scenarios;
#[cfg(target_arch = "wasm32")]
mod passkeys;
#[cfg(target_arch = "wasm32")]
mod passwordless;
#[cfg(target_arch = "wasm32")]
mod prototype;
#[cfg(target_arch = "wasm32")]
mod races;
#[cfg(target_arch = "wasm32")]
mod runner;
#[cfg(target_arch = "wasm32")]
mod seed;
#[cfg(target_arch = "wasm32")]
mod serve;
#[cfg(target_arch = "wasm32")]
mod service;
#[cfg(target_arch = "wasm32")]
mod stub;
#[cfg(target_arch = "wasm32")]
mod tokens;
#[cfg(target_arch = "wasm32")]
mod two_factor;
