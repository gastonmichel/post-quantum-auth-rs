//! The ports of the Workers runtime (ADP-5).

use core::time::Duration;
use std::sync::Arc;

use pqauth_core::Runtime;
use pqauth_core::ports::{Blocking, BlockingJob, BoxFuture, Clock, Entropy, Spawner, Timer};
use pqauth_crypto::OsEntropy;
use worker::wasm_bindgen::{JsCast as _, JsValue};
use worker::{Context, Delay};

/// The ports of the Workers runtime: the clock, the timer, the spawner, the blocking port and
/// the entropy source (ADP-5).
///
/// The function [`auth`](crate::auth) gives these ports to the builder. Use this type only if the
/// application makes its own builder.
///
/// The spawner keeps the context of one request. The runtime refuses a task after the end of that
/// request. Thus the application must make the ports again for each request.
#[derive(Clone)]
pub struct WorkersRuntime {
    context: Arc<Context>,
}

impl WorkersRuntime {
    /// Makes the ports for the request that has `context`.
    #[must_use]
    pub fn new(context: &Context) -> Self {
        // The type of the context has no `Clone`. The clone of the JavaScript value is the same
        // object.
        let context = JsValue::clone(context.as_ref()).unchecked_into();
        Self {
            context: Arc::new(Context::new(context)),
        }
    }
}

impl core::fmt::Debug for WorkersRuntime {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WorkersRuntime").finish_non_exhaustive()
    }
}

impl Runtime for WorkersRuntime {
    fn clock(&self) -> Arc<dyn Clock> {
        Arc::new(WorkersClock)
    }

    fn timer(&self) -> Arc<dyn Timer> {
        Arc::new(WorkersTimer)
    }

    fn spawner(&self) -> Arc<dyn Spawner> {
        Arc::new(WorkersSpawner(Arc::clone(&self.context)))
    }

    fn blocking(&self) -> Arc<dyn Blocking> {
        Arc::new(InlineBlocking)
    }

    fn entropy(&self) -> Arc<dyn Entropy> {
        Arc::new(OsEntropy)
    }
}

/// The clock `Date.now()`. The runtime does not change this time while the code runs, only after
/// an input or an output.
struct WorkersClock;

impl Clock for WorkersClock {
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "Date.now gives a whole positive number of milliseconds"
    )]
    fn now(&self) -> Duration {
        Duration::from_millis(worker::js_sys::Date::now() as u64)
    }
}

/// The timer, with `setTimeout`. A dropped future clears its timer.
struct WorkersTimer;

impl Timer for WorkersTimer {
    fn sleep(&self, duration: Duration) -> BoxFuture<'_, ()> {
        Box::pin(delay(duration))
    }
}

/// Completes after `duration`. A part of a millisecond rounds up, thus the end is not too early.
///
/// The maximum of `setTimeout` is 24.8 days. A longer duration is a chain of delays.
pub(crate) async fn delay(duration: Duration) {
    let mut rest = duration.as_nanos().div_ceil(1_000_000);
    loop {
        let part = i32::try_from(rest).unwrap_or(i32::MAX).unsigned_abs();
        Delay::from(Duration::from_millis(part.into())).await;
        rest = rest.saturating_sub(part.into());
        if rest == 0 {
            return;
        }
    }
}

/// The spawner, with `ctx.waitUntil`. The task can continue after the response.
struct WorkersSpawner(Arc<Context>);

impl Spawner for WorkersSpawner {
    fn spawn(&self, task: BoxFuture<'static, ()>) {
        self.0.wait_until(task);
    }
}

/// The blocking port. A Worker has no threads, thus the job runs inline.
struct InlineBlocking;

impl Blocking for InlineBlocking {
    fn run(&self, job: BlockingJob) -> BoxFuture<'_, ()> {
        Box::pin(async move { job() })
    }
}
