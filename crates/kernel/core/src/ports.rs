//! The ports of the kernel (ARC-3).
//!
//! A port is an object-safe trait with boxed futures that we write by hand.
//! `Auth` keeps each port as `Arc<dyn Port>`. The `Entropy`, `Clock` and
//! `HttpClient` ports are in `pqauth-rt`, because foundation crates use them.
//! This crate exports them again.

use core::fmt;
pub use core::time::Duration;

pub use pqauth_rt::{
    BoxFuture, Clock, Entropy, EntropyError, HttpClient, HttpClientError, MaybeSend, MaybeSync,
    OutboundMethod, OutboundRequest, OutboundResponse, UrlSource,
};

/// The port that waits for a duration.
///
/// The kernel uses it for the time limit of a hook (ARC-8).
pub trait Timer: MaybeSend + MaybeSync {
    /// Gives a future that completes after `duration`.
    fn sleep(&self, duration: Duration) -> BoxFuture<'_, ()>;
}

/// The port that runs a task after the server sends the response.
pub trait Spawner: MaybeSend + MaybeSync {
    /// Starts `task`. The task runs to its end without a caller that waits for it.
    fn spawn(&self, task: BoxFuture<'static, ()>);
}

/// A closure that uses much CPU time, for the [`Blocking`] port.
pub type BlockingJob = Box<dyn FnOnce() + Send + 'static>;

/// The port that runs a closure that uses much CPU time outside the async executor.
pub trait Blocking: MaybeSend + MaybeSync {
    /// Runs `job`. The future completes after `job` returns.
    fn run(&self, job: BlockingJob) -> BoxFuture<'_, ()>;
}

/// The port for counters and cache entries with a short life (STO-8).
///
/// No security-critical data is only in this store.
///
/// A key holds a value or a counter, not the two. [`set`](Self::set) makes the key hold a
/// value, and [`increment`](Self::increment) makes it hold a counter. The operation removes
/// what the key held before.
pub trait KeyValue: MaybeSend + MaybeSync {
    /// Gives the value of `key`, or `None` if the key has no value or its value expired.
    ///
    /// A key that holds a counter has no value. Thus the result is `None`.
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, KvError>>;

    /// Sets the value of `key`. The value expires after `ttl`.
    ///
    /// If the key holds a counter, this function removes the count. Thus the next
    /// increment starts at one in a new window.
    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        ttl: Duration,
    ) -> BoxFuture<'a, Result<(), KvError>>;

    /// Removes the value or the counter of `key`.
    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), KvError>>;

    /// Adds one to the counter of `key` and gives the new count and the time
    /// that remains in the window.
    ///
    /// The add is atomic. The window starts at the first increment. After the
    /// window, the count starts again at one. The store reads the count and
    /// the time that remains in the same atomic operation.
    ///
    /// If the key holds a value, live or expired, this function removes the value. Then
    /// it starts a new window at the count one. The bytes of the value have no effect on
    /// the count.
    fn increment<'a>(
        &'a self,
        key: &'a str,
        window: Duration,
    ) -> BoxFuture<'a, Result<Counted, KvError>>;
}

/// The result of [`KeyValue::increment`] (STO-8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counted {
    /// The count after the increment.
    pub count: u64,
    /// The time until the window of the key ends. The kernel uses it for the
    /// `Retry-After` header (ARC-7).
    pub remaining: Duration,
}

/// The key-value store cannot do the operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KvError {
    /// The server cannot connect to the store.
    Unavailable,
}

impl fmt::Display for KvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unavailable => "the key-value store is not available",
        })
    }
}

impl std::error::Error for KvError {}

#[cfg(test)]
mod tests {
    use super::*;
    use core::task::{Context, Poll, Waker};
    use std::sync::{Arc, Mutex};

    fn ready<T>(mut future: BoxFuture<'_, T>) -> T {
        let mut cx = Context::from_waker(Waker::noop());
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("the future of the test port is not ready"),
        }
    }

    struct ReadyTimer;

    impl Timer for ReadyTimer {
        fn sleep(&self, _duration: Duration) -> BoxFuture<'_, ()> {
            Box::pin(async {})
        }
    }

    #[test]
    fn arc_3_timer_is_an_object_safe_port() {
        let timer: Arc<dyn Timer> = Arc::new(ReadyTimer);
        ready(timer.sleep(Duration::from_secs(2)));
    }

    #[derive(Default)]
    struct QueueSpawner(Mutex<Vec<BoxFuture<'static, ()>>>);

    impl Spawner for QueueSpawner {
        fn spawn(&self, task: BoxFuture<'static, ()>) {
            self.0.lock().unwrap().push(task);
        }
    }

    #[test]
    fn arc_3_spawner_is_an_object_safe_port_that_takes_a_task() {
        let spawner = Arc::new(QueueSpawner::default());
        let port: Arc<dyn Spawner> = spawner.clone();
        let done = Arc::new(Mutex::new(false));
        let flag = Arc::clone(&done);
        port.spawn(Box::pin(async move {
            *flag.lock().unwrap() = true;
        }));
        let task = spawner.0.lock().unwrap().pop().unwrap();
        ready(task);
        assert!(*done.lock().unwrap());
    }

    struct InlineBlocking;

    impl Blocking for InlineBlocking {
        fn run(&self, job: BlockingJob) -> BoxFuture<'_, ()> {
            job();
            Box::pin(async {})
        }
    }

    #[test]
    fn arc_3_blocking_is_an_object_safe_port_that_runs_a_job() {
        let port: Arc<dyn Blocking> = Arc::new(InlineBlocking);
        let result = Arc::new(Mutex::new(0_u32));
        let slot = Arc::clone(&result);
        ready(port.run(Box::new(move || *slot.lock().unwrap() = 42)));
        assert_eq!(*result.lock().unwrap(), 42);
    }

    struct EmptyKeyValue;

    impl KeyValue for EmptyKeyValue {
        fn get<'a>(&'a self, _key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, KvError>> {
            Box::pin(async { Ok(None) })
        }

        fn set<'a>(
            &'a self,
            _key: &'a str,
            _value: &'a [u8],
            _ttl: Duration,
        ) -> BoxFuture<'a, Result<(), KvError>> {
            Box::pin(async { Err(KvError::Unavailable) })
        }

        fn delete<'a>(&'a self, _key: &'a str) -> BoxFuture<'a, Result<(), KvError>> {
            Box::pin(async { Ok(()) })
        }

        fn increment<'a>(
            &'a self,
            _key: &'a str,
            _window: Duration,
        ) -> BoxFuture<'a, Result<Counted, KvError>> {
            Box::pin(async {
                Ok(Counted {
                    count: 1,
                    remaining: Duration::from_secs(60),
                })
            })
        }
    }

    #[test]
    fn arc_3_key_value_is_an_object_safe_port_with_four_methods() {
        let port: Arc<dyn KeyValue> = Arc::new(EmptyKeyValue);
        assert_eq!(ready(port.get("k")), Ok(None));
        assert_eq!(
            ready(port.set("k", b"v", Duration::from_secs(1))),
            Err(KvError::Unavailable)
        );
        assert_eq!(ready(port.delete("k")), Ok(()));
        assert_eq!(
            ready(port.increment("k", Duration::from_secs(60))),
            Ok(Counted {
                count: 1,
                remaining: Duration::from_secs(60)
            })
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn arc_3_the_kernel_ports_are_send_and_sync_on_native_targets() {
        fn is_send_and_sync<T: Send + Sync + ?Sized>() {}
        is_send_and_sync::<dyn Timer>();
        is_send_and_sync::<dyn Spawner>();
        is_send_and_sync::<dyn Blocking>();
        is_send_and_sync::<dyn KeyValue>();
    }
}
