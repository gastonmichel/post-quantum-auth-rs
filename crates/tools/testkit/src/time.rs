//! The fake clock and the fake timer.
//!
//! The clock and the timer share one time. The time moves only when a test
//! calls [`FakeClock::advance`]. Then each timer whose deadline passed wakes.

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use pqauth_core::ports::{BoxFuture, Clock, Timer};

#[derive(Debug)]
struct State {
    now: Duration,
    next_sleeper: u64,
    sleepers: BTreeMap<u64, Waker>,
}

#[derive(Debug, Clone)]
struct Shared(Arc<Mutex<State>>);

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A clock that gives a fixed time until the test moves it.
///
/// A clone shares the time with the original.
#[derive(Debug, Clone)]
pub struct FakeClock(Shared);

impl FakeClock {
    /// Makes a clock at `since_epoch`, the duration since the Unix epoch.
    #[must_use]
    pub fn new(since_epoch: Duration) -> Self {
        Self(Shared(Arc::new(Mutex::new(State {
            now: since_epoch,
            next_sleeper: 0,
            sleepers: BTreeMap::new(),
        }))))
    }

    /// Moves the time forward by `by`, and wakes each waiting timer.
    pub fn advance(&self, by: Duration) {
        let sleepers = {
            let mut state = self.0.lock();
            state.now = state.now.saturating_add(by);
            core::mem::take(&mut state.sleepers)
        };
        for waker in sleepers.into_values() {
            waker.wake();
        }
    }

    /// Gives a timer that uses the time of this clock.
    #[must_use]
    pub fn timer(&self) -> FakeTimer {
        FakeTimer(self.0.clone())
    }
}

impl Clock for FakeClock {
    fn now(&self) -> Duration {
        self.0.lock().now
    }
}

/// A timer that completes when the test moves its [`FakeClock`] past the deadline.
#[derive(Debug, Clone)]
pub struct FakeTimer(Shared);

impl Timer for FakeTimer {
    fn sleep(&self, duration: Duration) -> BoxFuture<'_, ()> {
        let mut state = self.0.lock();
        let deadline = state.now.saturating_add(duration);
        let id = state.next_sleeper;
        state.next_sleeper = id.wrapping_add(1);
        Box::pin(Sleep {
            shared: self.0.clone(),
            id,
            deadline,
        })
    }
}

/// A pending sleep has one registration: a later poll replaces its waker, and `Drop` removes it.
struct Sleep {
    shared: Shared,
    id: u64,
    deadline: Duration,
}

impl Future for Sleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut state = self.shared.lock();
        if state.now >= self.deadline {
            Poll::Ready(())
        } else {
            state.sleepers.insert(self.id, cx.waker().clone());
            Poll::Pending
        }
    }
}

impl Drop for Sleep {
    fn drop(&mut self) {
        self.shared.lock().sleepers.remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::task::{Context, Poll, Waker};
    use pqauth_core::ports::{Clock, Timer};

    const START: Duration = Duration::from_micros(1_796_479_391_123_456);

    fn registrations(clock: &FakeClock) -> usize {
        clock.0.lock().sleepers.len()
    }

    #[test]
    fn qa_11_many_polls_of_one_pending_sleep_leave_one_registration() {
        let clock = FakeClock::new(START);
        let timer = clock.timer();
        let mut sleep = timer.sleep(Duration::from_secs(2));
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..5 {
            assert!(sleep.as_mut().poll(&mut cx).is_pending());
        }
        assert_eq!(registrations(&clock), 1);
    }

    #[test]
    fn qa_11_a_dropped_sleep_leaves_no_registration() {
        let clock = FakeClock::new(START);
        let timer = clock.timer();
        let mut sleep = timer.sleep(Duration::from_secs(2));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(sleep.as_mut().poll(&mut cx).is_pending());
        drop(sleep);
        assert_eq!(registrations(&clock), 0);
    }

    #[test]
    fn qa_11_the_fake_clock_gives_its_start_time_until_a_test_moves_it() {
        let clock = FakeClock::new(START);
        assert_eq!(clock.now(), START);
        assert_eq!(clock.now(), START);
        clock.advance(Duration::from_secs(90));
        assert_eq!(clock.now(), START + Duration::from_secs(90));
    }

    #[test]
    fn qa_11_a_clone_of_the_fake_clock_shares_the_time() {
        let clock = FakeClock::new(START);
        let other = clock.clone();
        other.advance(Duration::from_secs(1));
        assert_eq!(clock.now(), START + Duration::from_secs(1));
    }

    #[test]
    fn qa_11_the_fake_timer_completes_only_when_the_test_moves_the_clock() {
        let clock = FakeClock::new(START);
        let timer = clock.timer();
        let mut sleep = timer.sleep(Duration::from_secs(2));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(sleep.as_mut().poll(&mut cx).is_pending());
        clock.advance(Duration::from_secs(1));
        assert!(sleep.as_mut().poll(&mut cx).is_pending());
        clock.advance(Duration::from_secs(1));
        assert_eq!(sleep.as_mut().poll(&mut cx), Poll::Ready(()));
    }

    #[test]
    fn qa_11_the_fake_timer_wakes_the_task_when_the_test_moves_the_clock() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::task::Wake;

        struct Flag(AtomicBool);
        impl Wake for Flag {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let clock = FakeClock::new(START);
        let timer = clock.timer();
        let flag = Arc::new(Flag(AtomicBool::new(false)));
        let waker = Waker::from(Arc::clone(&flag));
        let mut cx = Context::from_waker(&waker);
        let mut sleep = timer.sleep(Duration::from_secs(5));
        assert!(sleep.as_mut().poll(&mut cx).is_pending());
        assert!(!flag.0.load(Ordering::SeqCst));
        clock.advance(Duration::from_secs(5));
        assert!(flag.0.load(Ordering::SeqCst));
    }
}
