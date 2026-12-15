//! The tests of the tokio ports (ADP-6, ARC-10).
//!
//! The tests use the tokio timer with a paused clock. No assertion reads the real clock.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use core::time::Duration;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use pqauth_core::Runtime;
use pqauth_runtime_tokio::TokioRuntime;
use pqauth_testkit::{FakeClock, MemoryKeyValue, MemoryStore, fixtures};

/// Runs `test` on a tokio runtime with one thread. With `paused`, the tokio clock does not move by itself.
fn run<F: Future<Output = ()>>(paused: bool, test: F) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(paused)
        .build()
        .unwrap();
    runtime.block_on(test);
}

#[test]
fn adp_6_the_timer_completes_after_the_duration() {
    run(true, async {
        let timer = TokioRuntime::new().timer();
        let start = tokio::time::Instant::now();
        timer.sleep(Duration::from_secs(2)).await;
        assert_eq!(start.elapsed(), Duration::from_secs(2));
    });
}

#[test]
fn adp_6_the_spawner_runs_the_task() {
    run(true, async {
        let spawner = TokioRuntime::new().spawner();
        let done = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&done);
        spawner.spawn(Box::pin(async move { flag.store(true, Ordering::SeqCst) }));
        while !done.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
    });
}

#[test]
fn adp_6_the_blocking_port_runs_the_job() {
    run(false, async {
        let blocking = TokioRuntime::new().blocking();
        let done = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&done);
        blocking
            .run(Box::new(move || flag.store(true, Ordering::SeqCst)))
            .await;
        assert!(done.load(Ordering::SeqCst));
    });
}

#[test]
fn adp_6_the_blocking_port_survives_a_job_that_panics() {
    run(false, async {
        let blocking = TokioRuntime::with_blocking_cap(1).blocking();
        #[allow(clippy::panic)]
        blocking.run(Box::new(|| panic!("a job that fails"))).await;
        let done = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&done);
        blocking
            .run(Box::new(move || flag.store(true, Ordering::SeqCst)))
            .await;
        assert!(done.load(Ordering::SeqCst));
    });
}

#[test]
fn arc_10_the_tokio_runtime_gives_the_entropy_source_to_the_builder() {
    let auth = pqauth_core::Auth::builder_unchecked()
        .base_url(fixtures::BASE_URL)
        .unwrap()
        .store(MemoryStore::new())
        .keyring(fixtures::keyring())
        .runtime(TokioRuntime::new())
        .key_value(MemoryKeyValue::new(Arc::new(FakeClock::new(
            fixtures::START,
        ))))
        .build()
        .unwrap();
    // The test reads no random bytes: an empty buffer does not call the operating system.
    assert_eq!(auth.entropy().fill(&mut []), Ok(()));
}
