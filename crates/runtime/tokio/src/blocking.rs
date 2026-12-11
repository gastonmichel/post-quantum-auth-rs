//! The blocking port of tokio, with a cap (ADP-6, CRY-9).
//!
//! The tokio features of the allowlist are `rt` and `time`. Thus the cap is
//! a small first-party counter, not the semaphore of tokio.

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};

use pqauth_core::ports::{Blocking, BlockingJob, BoxFuture};
use tokio::runtime::Handle;

/// The state of the cap: the free places and the tasks that wait for one.
#[derive(Debug)]
struct Places {
    free: usize,
    /// The identifier of the next waiting task.
    next: u64,
    /// The tasks that wait, in the sequence of arrival. Each task has one entry.
    waiting: VecDeque<(u64, Waker)>,
    /// The tasks that got a place from a release and did not take it yet.
    granted: Vec<u64>,
}

impl Places {
    /// Gives one place to the first waiting task, or to the free places.
    /// Gives the waker of the task that got the place.
    fn release(&mut self) -> Option<Waker> {
        if let Some((id, waker)) = self.waiting.pop_front() {
            self.granted.push(id);
            Some(waker)
        } else {
            self.free += 1;
            None
        }
    }
}

/// A count of places that the jobs share.
#[derive(Debug)]
struct Cap(Mutex<Places>);

impl Cap {
    fn new(cap: usize) -> Self {
        Self(Mutex::new(Places {
            free: cap.max(1),
            next: 0,
            waiting: VecDeque::new(),
            granted: Vec::new(),
        }))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Places> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits for a free place and takes it.
    fn take(self: &Arc<Self>) -> Take {
        Take {
            cap: Arc::clone(self),
            id: None,
        }
    }
}

/// The wait for a place. A release wakes only the task that gets the place.
/// A dropped wait leaves the queue, and it gives a place that it got to the next task.
#[derive(Debug)]
struct Take {
    cap: Arc<Cap>,
    /// The identifier of the entry in the queue, while the task waits.
    id: Option<u64>,
}

impl Future for Take {
    type Output = Place;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Place> {
        let cap = Arc::clone(&self.cap);
        let mut places = cap.lock();
        let Some(id) = self.id else {
            if places.free > 0 {
                places.free -= 1;
                return Poll::Ready(Place(Arc::clone(&cap)));
            }
            let id = places.next;
            places.next += 1;
            places.waiting.push_back((id, context.waker().clone()));
            self.id = Some(id);
            return Poll::Pending;
        };
        if let Some(index) = places.granted.iter().position(|granted| *granted == id) {
            places.granted.swap_remove(index);
            self.id = None;
            return Poll::Ready(Place(Arc::clone(&cap)));
        }
        if let Some((_, waker)) = places.waiting.iter_mut().find(|(entry, _)| *entry == id) {
            waker.clone_from(context.waker());
        }
        Poll::Pending
    }
}

impl Drop for Take {
    fn drop(&mut self) {
        let Some(id) = self.id else {
            return;
        };
        let wake = {
            let mut places = self.cap.lock();
            if let Some(index) = places.granted.iter().position(|granted| *granted == id) {
                places.granted.swap_remove(index);
                places.release()
            } else {
                places.waiting.retain(|(entry, _)| *entry != id);
                None
            }
        };
        if let Some(waker) = wake {
            waker.wake();
        }
    }
}

/// One taken place. The drop gives the place to the next waiting task, and wakes only that task.
#[derive(Debug)]
struct Place(Arc<Cap>);

impl Drop for Place {
    fn drop(&mut self) {
        let wake = self.0.lock().release();
        if let Some(waker) = wake {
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

    /// A waker that counts its wakes.
    #[derive(Default)]
    struct Counter(std::sync::atomic::AtomicUsize);

    impl std::task::Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[test]
    fn adp_6_one_release_wakes_one_waiter_and_not_each_waiter() {
        let cap = Arc::new(Cap::new(1));
        let Poll::Ready(first) = poll_once(pin!(cap.take())) else {
            panic!("the first place is not free");
        };
        let counter = Arc::new(Counter::default());
        let waker = Waker::from(Arc::clone(&counter));
        let mut waiters = [
            Box::pin(cap.take()),
            Box::pin(cap.take()),
            Box::pin(cap.take()),
        ];
        for _ in 0..2 {
            for waiter in &mut waiters {
                let poll = waiter.as_mut().poll(&mut Context::from_waker(&waker));
                assert!(poll.is_pending());
            }
        }
        drop(first);
        assert_eq!(counter.0.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn adp_6_a_woken_waiter_that_is_dropped_gives_the_place_to_the_next_waiter() {
        let cap = Arc::new(Cap::new(1));
        let Poll::Ready(first) = poll_once(pin!(cap.take())) else {
            panic!("the first place is not free");
        };
        let mut woken = Box::pin(cap.take());
        assert!(poll_once(woken.as_mut()).is_pending());
        let mut next = pin!(cap.take());
        assert!(poll_once(next.as_mut()).is_pending());
        drop(first);
        drop(woken);
        assert!(poll_once(next.as_mut()).is_ready());
    }

    #[test]
    fn adp_6_with_a_cap_of_one_all_queued_jobs_complete_one_at_a_time() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let blocking = Arc::new(TokioBlocking::new(1));
        let running = Arc::new(AtomicUsize::new(0));
        let most = Arc::new(AtomicUsize::new(0));
        let done = Arc::new(AtomicUsize::new(0));
        runtime.block_on(async {
            let tasks: Vec<_> = (0..8)
                .map(|_| {
                    let blocking = Arc::clone(&blocking);
                    let (running, most, done) =
                        (Arc::clone(&running), Arc::clone(&most), Arc::clone(&done));
                    tokio::spawn(async move {
                        blocking
                            .run(Box::new(move || {
                                let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                                most.fetch_max(now, Ordering::SeqCst);
                                running.fetch_sub(1, Ordering::SeqCst);
                                done.fetch_add(1, Ordering::SeqCst);
                            }))
                            .await;
                    })
                })
                .collect();
            for task in tasks {
                task.await.unwrap();
            }
        });
        assert_eq!(done.load(Ordering::SeqCst), 8);
        assert_eq!(most.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn adp_6_the_cap_has_a_minimum_of_one_place() {
        let cap = Arc::new(Cap::new(0));
        assert!(poll_once(pin!(cap.take())).is_ready());
    }
}
