//! Deterministic fakes for the ports of pqauth, the test builder and the
//! fixtures (QA-11).
//!
//! No fake reads the real clock or real entropy, and no fake uses the
//! network. A test moves the fake clock. It does not wait with a sleep.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

mod blocking;
mod builder;
mod entropy;
mod events;
mod future;
mod http;
mod key_value;
mod mail;
mod spawner;
mod store;
mod time;

pub use blocking::InlineBlocking;
pub use builder::{FakeRuntime, TestPorts, builder, fixtures};
pub use entropy::FakeEntropy;
pub use events::MemoryEventSink;
pub use future::now_or_never;
pub use http::FakeHttpClient;
pub use key_value::MemoryKeyValue;
pub use mail::MailOutbox;
pub use spawner::FakeSpawner;
pub use store::MemoryStore;
pub use time::{FakeClock, FakeTimer};
