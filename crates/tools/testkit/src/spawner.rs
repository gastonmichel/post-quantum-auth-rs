//! The fake spawner.

use core::task::{Context, Poll, Waker};
use std::sync::{Arc, Mutex, PoisonError};

use pqauth_core::ports::{BoxFuture, Spawner};

/// A spawner that keeps each task until the test runs it.
///
/// A clone shares the tasks with the original.
#[derive(Clone, Default)]
pub struct FakeSpawner(Arc<Mutex<Vec<BoxFuture<'static, ()>>>>);

impl FakeSpawner {
    /// Makes a spawner with no task.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Gives the count of tasks that did not complete.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).len()
    }

    /// Polls each task one time. Keeps the tasks that are not ready, and gives the count of tasks that completed.
    pub fn run_until_idle(&self) -> usize {
        let tasks = core::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner));
        let mut cx = Context::from_waker(Waker::noop());
        let mut completed = 0;
        let mut waiting = Vec::new();
        for mut task in tasks {
            match task.as_mut().poll(&mut cx) {
                Poll::Ready(()) => completed += 1,
                Poll::Pending => waiting.push(task),
            }
        }
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(waiting);
        completed
    }
}

impl Spawner for FakeSpawner {
    fn spawn(&self, task: BoxFuture<'static, ()>) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(task);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqauth_core::ports::Spawner;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[test]
    fn qa_11_the_fake_spawner_runs_a_task_only_when_the_test_asks() {
        let spawner = FakeSpawner::new();
        let count = Arc::new(AtomicU32::new(0));
        let task_count = Arc::clone(&count);
        spawner.spawn(Box::pin(async move {
            task_count.fetch_add(1, Ordering::SeqCst);
        }));
        assert_eq!(count.load(Ordering::SeqCst), 0);
        assert_eq!(spawner.pending(), 1);
        assert_eq!(spawner.run_until_idle(), 1);
        assert_eq!(count.load(Ordering::SeqCst), 1);
        assert_eq!(spawner.pending(), 0);
    }

    #[test]
    fn qa_11_the_fake_spawner_keeps_a_task_that_is_not_ready() {
        let spawner = FakeSpawner::new();
        spawner.spawn(Box::pin(core::future::pending()));
        assert_eq!(spawner.run_until_idle(), 0);
        assert_eq!(spawner.pending(), 1);
    }
}
