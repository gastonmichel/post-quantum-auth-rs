//! The key-value store of pqauth for Cloudflare Workers (STO-8, ADP-5).
//!
//! The store keeps all the counters and the locks in one Durable Object. Thus a count is exact for
//! all locations. A native build is empty, because a Durable Object exists only in a Worker.

#[cfg(target_arch = "wasm32")]
mod object;
#[cfg(target_arch = "wasm32")]
mod store;

#[cfg(target_arch = "wasm32")]
pub use object::CounterObject;
#[cfg(target_arch = "wasm32")]
pub use store::WorkersKeyValue;
