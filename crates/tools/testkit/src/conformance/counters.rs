//! The cases of the SQL counter store (STO-8).
//!
//! Each case is generic over a [`ConformanceCounters`]. Each SQL store crate runs
//! all the cases with the macro [`counter_conformance!`](crate::counter_conformance).
//! The memory store runs only the cases of a key that changes its kind.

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
    "sto_8_an_increment_of_a_live_value_removes_it_and_starts_a_new_window",
    "sto_8_an_increment_of_an_expired_value_removes_it_and_starts_a_new_window",
    "sto_8_a_set_on_a_counter_removes_the_count",
    "sto_8_a_get_on_a_counter_gives_no_value",
    "sto_8_a_delete_of_a_counter_removes_the_count_and_the_window",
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

/// The values of the cases for a key that changes its kind. One value has the 8 bytes of
/// the number 7, and one value has no bytes. The bytes have no effect on the count.
const VALUES: [&[u8]; 3] = [&7_u64.to_be_bytes(), b"one", b""];

/// STO-8: increments `key`, which holds a value, and makes sure that the value has no
/// effect on the counter. The window of the counter is 60 seconds.
async fn increment_starts_a_new_counter(clock: &FakeClock, store: &dyn KeyValue, key: &str) {
    let window = Duration::from_secs(60);
    let counted = |count, remaining| Ok(Counted { count, remaining });
    assert_eq!(
        store.increment(key, window).await,
        counted(1, window),
        "{key}"
    );
    assert_eq!(store.get(key).await, Ok(None), "{key}");
    clock.advance(Duration::from_secs(59));
    assert_eq!(
        store.increment(key, window).await,
        counted(2, Duration::from_secs(1)),
        "{key}"
    );
    assert_eq!(store.get(key).await, Ok(None), "{key}");
    clock.advance(Duration::from_secs(1));
    assert_eq!(
        store.increment(key, window).await,
        counted(1, window),
        "{key}"
    );
}

/// STO-8: an increment of a key that holds a live value removes the value, and it starts a
/// new window at the count 1.
pub async fn sto_8_an_increment_of_a_live_value_removes_it_and_starts_a_new_window<
    S: ConformanceCounters,
>(
    case: S,
) {
    let (clock, _cleanup, store) = given(&case);
    for (n, value) in VALUES.into_iter().enumerate() {
        let key = format!("pqauth:kind:{n}");
        let ttl = Duration::from_secs(10);
        store.set(&key, value, ttl).await.unwrap();
        clock.advance(Duration::from_secs(5));
        assert_eq!(store.get(&key).await, Ok(Some(value.to_vec())), "{key}");
        increment_starts_a_new_counter(&clock, &*store, &key).await;
    }
}

/// STO-8: an increment of a key that holds an expired value removes the value, and it starts
/// a new window at the count 1. The old value does not come back.
pub async fn sto_8_an_increment_of_an_expired_value_removes_it_and_starts_a_new_window<
    S: ConformanceCounters,
>(
    case: S,
) {
    let (clock, _cleanup, store) = given(&case);
    for (n, value) in VALUES.into_iter().enumerate() {
        let key = format!("pqauth:kind:{n}");
        let ttl = Duration::from_secs(10);
        store.set(&key, value, ttl).await.unwrap();
        // No call reads the key between the expiry and the increment.
        clock.advance(ttl);
        increment_starts_a_new_counter(&clock, &*store, &key).await;
    }
}

/// STO-8: a set on a key that holds a counter removes the count. The next increment starts
/// at 1 in a new window.
pub async fn sto_8_a_set_on_a_counter_removes_the_count<S: ConformanceCounters>(case: S) {
    let (clock, _cleanup, store) = given(&case);
    for (n, value) in VALUES.into_iter().enumerate() {
        let key = format!("pqauth:kind:{n}");
        for _ in 0..3 {
            store
                .increment(&key, Duration::from_secs(60))
                .await
                .unwrap();
        }
        let ttl = Duration::from_secs(10);
        store.set(&key, value, ttl).await.unwrap();
        clock.advance(Duration::from_secs(9));
        assert_eq!(store.get(&key).await, Ok(Some(value.to_vec())), "{key}");
        increment_starts_a_new_counter(&clock, &*store, &key).await;
        // The value expires at its own time, not at the end of the window of the counter.
        store.set(&key, value, ttl).await.unwrap();
        clock.advance(ttl);
        assert_eq!(store.get(&key).await, Ok(None), "{key}");
    }
}

/// STO-8: a get on a key that holds a counter gives no value, and it does not change the count.
pub async fn sto_8_a_get_on_a_counter_gives_no_value<S: ConformanceCounters>(case: S) {
    let (_clock, _cleanup, store) = given(&case);
    let window = Duration::from_secs(60);
    for count in 1..=3 {
        assert_eq!(
            store.increment("pqauth:kind:a", window).await,
            Ok(Counted {
                count,
                remaining: window
            })
        );
        assert_eq!(store.get("pqauth:kind:a").await, Ok(None));
    }
}

/// STO-8: a delete of a key that holds a counter removes the count and the window. The next
/// increment starts at 1 in a new window.
pub async fn sto_8_a_delete_of_a_counter_removes_the_count_and_the_window<
    S: ConformanceCounters,
>(
    case: S,
) {
    let (clock, _cleanup, store) = given(&case);
    let window = Duration::from_secs(60);
    let counted = |count, remaining| Ok(Counted { count, remaining });
    let key = "pqauth:kind:a";
    assert_eq!(store.increment(key, window).await, counted(1, window));
    clock.advance(Duration::from_secs(20));
    assert_eq!(
        store.increment(key, window).await,
        counted(2, Duration::from_secs(40))
    );
    store.delete(key).await.unwrap();
    assert_eq!(store.increment(key, window).await, counted(1, window));
}
