//! The cases of the SQL counter store (STO-8).
//!
//! Each case is generic over a [`ConformanceCounters`]. Each SQL store crate runs
//! all the cases with the macro [`counter_conformance!`](crate::counter_conformance).

use core::sync::atomic::{AtomicBool, Ordering};
use core::time::Duration;
use std::sync::Arc;

use pqauth_core::ports::{BoxFuture, Clock, Counted, Entropy, EntropyError, KeyValue};

use super::join::join_all;
use crate::{FakeClock, fixtures};

/// A SQL counter store that the conformance suite can examine (STO-8).
pub trait ConformanceCounters {
    /// Gives the `KeyValue` port of the store under test, with `clock` and `entropy`.
    fn counters(&self, clock: Arc<dyn Clock>, entropy: Arc<dyn Entropy>) -> Arc<dyn KeyValue>;

    /// Gives the count of rows in the table `pqauth_counters`, also the expired rows.
    fn counter_rows(&self) -> BoxFuture<'_, u64>;
}

/// The name of each case of the counter suite. A SQL store crate must run each one.
pub const COUNTER_CASES: &[&str] = &[
    "sto_8_increment_counts_in_the_window_and_gives_the_time_that_remains",
    "sto_8_concurrent_increments_give_each_count_one_time",
    "sto_8_a_value_stays_until_it_expires_and_delete_removes_it",
    "sto_8_a_selected_write_deletes_a_maximum_of_100_expired_rows",
];

/// An entropy source that selects each counter write for the cleanup, or no write.
#[derive(Debug, Default)]
struct Cleanup(AtomicBool);

impl Cleanup {
    fn select(&self, on: bool) {
        self.0.store(on, Ordering::SeqCst);
    }
}

impl Entropy for Cleanup {
    fn fill(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
        // The value 0 selects the write, and the value 0xFF..FF does not (STO-8).
        let byte = if self.0.load(Ordering::SeqCst) {
            0
        } else {
            0xFF
        };
        dest.fill(byte);
        Ok(())
    }
}

/// The store under test, its clock and its entropy source. No write is selected for the cleanup.
fn given<S: ConformanceCounters>(case: &S) -> (FakeClock, Arc<Cleanup>, Arc<dyn KeyValue>) {
    let clock = FakeClock::new(fixtures::START);
    let cleanup = Arc::new(Cleanup::default());
    let store = case.counters(Arc::new(clock.clone()), cleanup.clone());
    (clock, cleanup, store)
}

/// STO-8: one atomic upsert counts a request and uses the row again after the window.
/// It gives the count and the time until the window ends.
pub async fn sto_8_increment_counts_in_the_window_and_gives_the_time_that_remains<
    S: ConformanceCounters,
>(
    case: S,
) {
    let (clock, _cleanup, store) = given(&case);
    let window = Duration::from_secs(60);
    let counted = |count, remaining| Ok(Counted { count, remaining });
    assert_eq!(
        store.increment("pqauth:rate:a", window).await,
        counted(1, window)
    );
    clock.advance(Duration::from_millis(20_500));
    assert_eq!(
        store.increment("pqauth:rate:a", window).await,
        counted(2, Duration::from_millis(39_500))
    );
    assert_eq!(
        store.increment("pqauth:rate:b", window).await,
        counted(1, window)
    );
    clock.advance(Duration::from_millis(39_500));
    assert_eq!(
        store.increment("pqauth:rate:a", window).await,
        counted(1, window)
    );
    assert_eq!(case.counter_rows().await, 2);
}

/// STO-8: the increment is atomic. Many requests at the same time never get the same count.
pub async fn sto_8_concurrent_increments_give_each_count_one_time<S: ConformanceCounters>(case: S) {
    let (_clock, _cleanup, store) = given(&case);
    let window = Duration::from_secs(60);
    let increments = (0..20)
        .map(|_| store.increment("pqauth:rate:a", window))
        .collect();
    let mut counts: Vec<u64> = join_all(increments)
        .await
        .into_iter()
        .map(|result| result.unwrap().count)
        .collect();
    counts.sort_unstable();
    assert_eq!(counts, (1..=20).collect::<Vec<u64>>());
}

/// STO-8: a value stays until its time ends, and delete removes it. A counter has no value.
pub async fn sto_8_a_value_stays_until_it_expires_and_delete_removes_it<S: ConformanceCounters>(
    case: S,
) {
    let (clock, _cleanup, store) = given(&case);
    let ttl = Duration::from_secs(10);
    store.set("pqauth:lock:a", b"one", ttl).await.unwrap();
    store.set("pqauth:lock:a", b"two", ttl).await.unwrap();
    store.set("pqauth:lock:b", b"three", ttl).await.unwrap();
    assert_eq!(store.get("pqauth:lock:a").await, Ok(Some(b"two".to_vec())));
    store.delete("pqauth:lock:b").await.unwrap();
    assert_eq!(store.get("pqauth:lock:b").await, Ok(None));
    clock.advance(Duration::from_micros(9_999_999));
    assert_eq!(store.get("pqauth:lock:a").await, Ok(Some(b"two".to_vec())));
    clock.advance(Duration::from_micros(1));
    assert_eq!(store.get("pqauth:lock:a").await, Ok(None));
    store.increment("pqauth:rate:a", ttl).await.unwrap();
    assert_eq!(store.get("pqauth:rate:a").await, Ok(None));
    assert_eq!(store.get("pqauth:unknown").await, Ok(None));
}

/// STO-8: a write that the entropy source selects also deletes a maximum of 100
/// expired rows. A write that it does not select deletes no row.
pub async fn sto_8_a_selected_write_deletes_a_maximum_of_100_expired_rows<
    S: ConformanceCounters,
>(
    case: S,
) {
    let (clock, cleanup, store) = given(&case);
    let short = Duration::from_secs(1);
    let long = Duration::from_secs(60);
    for n in 0..140 {
        store
            .increment(&format!("pqauth:rate:{n}"), short)
            .await
            .unwrap();
    }
    store.set("pqauth:lock:old", b"1", short).await.unwrap();
    store.increment("pqauth:rate:live", long).await.unwrap();
    store.set("pqauth:lock:live", b"2", long).await.unwrap();
    clock.advance(short);
    store.increment("pqauth:rate:other", long).await.unwrap();
    assert_eq!(case.counter_rows().await, 144);
    cleanup.select(true);
    store.increment("pqauth:rate:new", long).await.unwrap();
    assert_eq!(case.counter_rows().await, 45);
    store.set("pqauth:lock:new", b"3", long).await.unwrap();
    assert_eq!(case.counter_rows().await, 5);
    assert_eq!(
        store
            .increment("pqauth:rate:live", long)
            .await
            .map(|c| c.count),
        Ok(2)
    );
    assert_eq!(store.get("pqauth:lock:live").await, Ok(Some(b"2".to_vec())));
}
