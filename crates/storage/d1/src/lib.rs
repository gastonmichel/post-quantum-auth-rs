//! The Cloudflare D1 store of pqauth (STO-1, STO-18).
//!
//! The crate runs the SQL files and the lists of statements of `pqauth-store-sqlite`. A list is
//! one batch of D1.
//!
//! This is a trial. The store has only the two-factor feature, and a native build is empty,
//! because D1 exists only in a Worker.

#[cfg(all(feature = "two-factor", target_arch = "wasm32"))]
mod lists;
#[cfg(target_arch = "wasm32")]
mod store;

#[cfg(target_arch = "wasm32")]
pub use store::D1Store;
