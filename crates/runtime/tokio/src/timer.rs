//! The timer of tokio (ARC-8, ADP-6).

use core::time::Duration;

use pqauth_core::ports::{BoxFuture, Timer};

/// The timer: `tokio::time::sleep`.
#[derive(Debug, Clone, Copy, Default)]
pub struct TokioTimer;

impl Timer for TokioTimer {
    fn sleep(&self, duration: Duration) -> BoxFuture<'_, ()> {
        Box::pin(tokio::time::sleep(duration))
    }
}
