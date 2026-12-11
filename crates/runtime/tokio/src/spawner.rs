//! The spawner of tokio (ARC-11, ADP-6).

use pqauth_core::ports::{BoxFuture, Spawner};
use tokio::runtime::Handle;

/// The spawner: `tokio::spawn` on the runtime of the caller.
///
/// Outside a tokio runtime, the spawner drops the task and does not panic
/// (POL-8). The kernel calls it only in a request, thus in a runtime.
#[derive(Debug, Clone, Copy, Default)]
pub struct TokioSpawner;

impl Spawner for TokioSpawner {
    fn spawn(&self, task: BoxFuture<'static, ()>) {
        if let Ok(handle) = Handle::try_current() {
            drop(handle.spawn(task));
        }
    }
}
