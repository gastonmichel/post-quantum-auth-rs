//! The blocking port of tokio, with a cap (ADP-6, CRY-9).
//!
//! The tokio features of the allowlist are `rt` and `time`. Thus the cap is
//! a small first-party counter, not the semaphore of tokio.

use core::future::poll_fn;
use core::task::{Poll, Waker};
use std::sync::{Arc, Mutex, PoisonError};

use pqauth_core::ports::{Blocking, BlockingJob, BoxFuture};
use tokio::runtime::Handle;

/// The state of the cap: the free places and the tasks that wait for one.
#[derive(Debug)]
struct Places {
    free: usize,
    waiting: Vec<Waker>,
}

/// A count of places that the jobs share.
#[derive(Debug)]
struct Cap(Mutex<Places>);

impl Cap {
    fn new(cap: usize) -> Self {
        Self(Mutex::new(Places {
            free: cap.max(1),
            waiting: Vec::new(),
        }))
    }

    /// Waits for a free place and takes it.
    async fn take(self: &Arc<Self>) -> Place {
        poll_fn(|context| {
            let mut places = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            if places.free > 0 {
                places.free -= 1;
                return Poll::Ready(Place(Arc::clone(self)));
            }
            places.waiting.push(context.waker().clone());
            Poll::Pending
        })
        .await
    }
}

/// One taken place. The drop gives the place back and wakes each waiting task.
/// A waiting task that was dropped does not keep the place from the others.
#[derive(Debug)]
struct Place(Arc<Cap>);

impl Drop for Place {
    fn drop(&mut self) {
        let waiting = {
            let mut places = self.0.0.lock().unwrap_or_else(PoisonError::into_inner);
            places.free += 1;
            core::mem::take(&mut places.waiting)
        };
        for waker in waiting {
            waker.wake();
        }
    }
}

/// The blocking port: `spawn_blocking` with a cap on the jobs that run at the same time.
#[derive(Debug)]
pub struct TokioBlocking {
    cap: Arc<Cap>,
}

impl TokioBlocking {
    /// Makes the port with `cap` jobs at the same time, with a minimum of one.
    #[must_use]
    pub fn new(cap: usize) -> Self {
        Self {
            cap: Arc::new(Cap::new(cap)),
        }
    }
}

impl Blocking for TokioBlocking {
    fn run(&self, job: BlockingJob) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let place = self.cap.take().await;
            let Ok(handle) = Handle::try_current() else {
                // Outside a tokio runtime, the job runs inline (POL-8).
                job();
                return;
            };
            // The place goes into the job. Thus the cap holds until the job
            // ends, also when the caller stops to wait.
            let task = handle.spawn_blocking(move || {
                let _place = place;
                job();
            });
            // A job that panics gives an error here. The port does not panic again.
            let _ = task.await;
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::pin::pin;
    use core::task::Context;

    fn poll_once<F: Future>(future: core::pin::Pin<&mut F>) -> Poll<F::Output> {
        future.poll(&mut Context::from_waker(Waker::noop()))
    }

    #[test]
    fn adp_6_the_cap_holds_a_job_until_a_place_is_free() {
        let cap = Arc::new(Cap::new(1));
        let Poll::Ready(first) = poll_once(pin!(cap.take())) else {
            panic!("the first place is not free");
        };
        let mut second = pin!(cap.take());
        assert!(poll_once(second.as_mut()).is_pending());
        drop(first);
        assert!(poll_once(second.as_mut()).is_ready());
    }

    #[test]
    fn adp_6_a_dropped_waiting_task_does_not_keep_the_place() {
        let cap = Arc::new(Cap::new(1));
        let Poll::Ready(first) = poll_once(pin!(cap.take())) else {
            panic!("the first place is not free");
        };
        {
            let mut dropped = pin!(cap.take());
            assert!(poll_once(dropped.as_mut()).is_pending());
        }
        let mut third = pin!(cap.take());
        assert!(poll_once(third.as_mut()).is_pending());
        drop(first);
        assert!(poll_once(third.as_mut()).is_ready());
    }

    #[test]
    fn adp_6_the_cap_has_a_minimum_of_one_place() {
        let cap = Arc::new(Cap::new(0));
        assert!(poll_once(pin!(cap.take())).is_ready());
    }
}
