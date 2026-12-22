//! The Cloudflare D1 store of pqauth (STO-1, STO-18).
//!
//! The crate runs the SQL files and the lists of statements of `pqauth-store-sqlite`. A list is
//! one batch of D1.
//!
//! The store implements each repository trait that the SQLite store implements. The kernel
//! functions are always there: the users, the sessions, the challenges, the known devices, the
//! attempt counters and the maintenance. Each feature has a cargo feature with its name:
//! `admin`, `api-keys`, `credentials`, `oauth-client`, `oauth-provider`, `organizations`,
//! `passkeys`, `passwordless`, `tokens` and `two-factor`. A native build is empty, because D1
//! exists only in a Worker.
//!
//! The store also has the migration runner (STO-7). `D1Store::migrate` applies the migration files
//! of the SQLite store, and one batch has one file and its record. Migrations never run without
//! this call. `D1Store::check` is the check at startup.
//!
//! D1 gives each integer as a JavaScript number, which is exact only to 2^53 - 1. The store gives
//! an error for a larger parameter, and then it runs no statement.

// The lists of the SQLite store name the types of this crate. See the manifest.
#[cfg(feature = "credentials")]
use pqauth_credentials as _;

#[cfg(target_arch = "wasm32")]
mod lists;
#[cfg(target_arch = "wasm32")]
mod migrate;
#[cfg(target_arch = "wasm32")]
mod store;

#[cfg(target_arch = "wasm32")]
pub use pqauth_store_sqlite::MIGRATIONS;
#[cfg(target_arch = "wasm32")]
pub use store::D1Store;
