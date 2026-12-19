//! The key-value store of pqauth for Cloudflare Workers (STO-8, ADP-5).
//!
//! The store keeps all the counters and the locks in one Durable Object. Thus a count is exact for
//! all locations. A native build is empty, because a Durable Object exists only in a Worker.
//!
//! The application gives the store to the builder, with the clock and the entropy source of its
//! runtime:
//!
//! ```ignore
//! let counters = env.durable_object("AUTH_COUNTERS")?;
//! let builder = builder.key_value(WorkersKeyValue::new(counters, clock, entropy));
//! ```
//!
//! The configuration of the Worker must have the binding and the class. The application selects
//! the name of the binding. The class must be in `new_sqlite_classes`, because the object uses the
//! SQLite storage:
//!
//! ```toml
//! [[durable_objects.bindings]]
//! name = "AUTH_COUNTERS"
//! class_name = "CounterObject"
//!
//! [[migrations]]
//! tag = "v1"
//! new_sqlite_classes = ["CounterObject"]
//! ```
//!
//! Each value that the port sets is in the object, also a cache entry. The port does not tell a
//! cache entry from a lock, and a lock must not go to Workers KV. Workers KV shows a write to the
//! other locations only after some time, and the minimum life of its entries is 60 seconds.

#[cfg(target_arch = "wasm32")]
#[expect(
    missing_docs,
    reason = "the macro durable_object makes functions with no documentation"
)]
mod object;
#[cfg(target_arch = "wasm32")]
mod store;

#[cfg(target_arch = "wasm32")]
pub use object::CounterObject;
#[cfg(target_arch = "wasm32")]
pub use store::WorkersKeyValue;
#[cfg(all(target_arch = "wasm32", feature = "test-support"))]
#[doc(hidden)]
pub use store::counter_rows;
