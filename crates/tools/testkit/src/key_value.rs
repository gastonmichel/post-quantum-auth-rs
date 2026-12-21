//! The key-value store in memory (STO-8).

use core::time::Duration;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use pqauth_core::ports::{BoxFuture, Clock, Counted, KeyValue, KvError};

/// What a key holds: a value or a counter, not the two (STO-8).
#[derive(Debug)]
enum Held {
    Value(Vec<u8>),
    Counter(u64),
}

#[derive(Debug)]
struct Entry {
    held: Held,
    expires_at: Duration,
}

/// A key-value store in memory that reads the time from a clock port.
pub struct MemoryKeyValue {
    clock: Arc<dyn Clock>,
    entries: Mutex<HashMap<String, Entry>>,
}

impl MemoryKeyValue {
    /// Makes an empty store that reads the time from `clock`.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Removes the entry of `key` if it expired, and then calls `f`. Other keys stay as they are.
    fn with_live_entry<T>(
        &self,
        key: &str,
        f: impl FnOnce(&mut HashMap<String, Entry>, Duration) -> T,
    ) -> T {
        let now = self.clock.now();
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if entries
            .get(key)
            .is_some_and(|entry| entry.expires_at <= now)
        {
            entries.remove(key);
        }
        f(&mut entries, now)
    }
}

impl KeyValue for MemoryKeyValue {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, KvError>> {
        let value = self.with_live_entry(key, |entries, _| match &entries.get(key)?.held {
            Held::Value(value) => Some(value.clone()),
            Held::Counter(_) => None,
        });
        Box::pin(async move { Ok(value) })
    }

    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        ttl: Duration,
    ) -> BoxFuture<'a, Result<(), KvError>> {
        self.with_live_entry(key, |entries, now| {
            let entry = Entry {
                held: Held::Value(value.to_vec()),
                expires_at: now.saturating_add(ttl),
            };
            entries.insert(key.to_owned(), entry);
        });
        Box::pin(async { Ok(()) })
    }

    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), KvError>> {
        self.with_live_entry(key, |entries, _| entries.remove(key));
        Box::pin(async { Ok(()) })
    }

    fn increment<'a>(
        &'a self,
        key: &'a str,
        window: Duration,
    ) -> BoxFuture<'a, Result<Counted, KvError>> {
        let counted = self.with_live_entry(key, |entries, now| {
            let (previous, expires_at) = match entries.get(key) {
                Some(Entry {
                    held: Held::Counter(count),
                    expires_at,
                }) => (*count, *expires_at),
                _ => (0, now.saturating_add(window)),
            };
            let count = previous.saturating_add(1);
            let held = Held::Counter(count);
            entries.insert(key.to_owned(), Entry { held, expires_at });
            Counted {
                count,
                remaining: expires_at.saturating_sub(now),
            }
        });
        Box::pin(async move { Ok(counted) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conformance::{self, ConformanceCounters};
    use crate::{FakeClock, now_or_never};
    use pqauth_core::ports::{Counted, Entropy, KeyValue};

    const START: Duration = Duration::from_secs(1_796_479_391);

    fn store() -> (FakeClock, MemoryKeyValue) {
        let clock = FakeClock::new(START);
        let store = MemoryKeyValue::new(Arc::new(clock.clone()));
        (clock, store)
    }

    #[test]
    fn qa_11_the_memory_store_keeps_a_value_until_it_expires() {
        let (clock, store) = store();
        now_or_never(store.set("k", b"v", Duration::from_secs(10)))
            .unwrap()
            .unwrap();
        assert_eq!(
            now_or_never(store.get("k")).unwrap(),
            Ok(Some(b"v".to_vec()))
        );
        clock.advance(Duration::from_secs(10));
        assert_eq!(now_or_never(store.get("k")).unwrap(), Ok(None));
    }

    #[test]
    fn qa_11_an_expired_key_that_no_call_touched_does_not_change_the_result_of_another_key() {
        let (clock, store) = store();
        now_or_never(store.set("old", b"1", Duration::from_secs(1)))
            .unwrap()
            .unwrap();
        now_or_never(store.set("new", b"2", Duration::from_secs(60)))
            .unwrap()
            .unwrap();
        clock.advance(Duration::from_secs(5));
        assert_eq!(
            now_or_never(store.get("new")).unwrap(),
            Ok(Some(b"2".to_vec()))
        );
        assert_eq!(
            now_or_never(store.increment("new", Duration::from_secs(60)))
                .unwrap()
                .map(|counted| counted.count),
            Ok(1)
        );
        assert_eq!(now_or_never(store.get("old")).unwrap(), Ok(None));
    }

    #[test]
    fn qa_11_a_call_examines_only_the_key_that_it_uses() {
        let (clock, store) = store();
        now_or_never(store.set("old", b"1", Duration::from_secs(1)))
            .unwrap()
            .unwrap();
        clock.advance(Duration::from_secs(5));
        now_or_never(store.get("new")).unwrap().unwrap();
        now_or_never(store.set("new", b"2", Duration::from_secs(60)))
            .unwrap()
            .unwrap();
        let entries = store.entries.lock().unwrap();
        assert!(entries.contains_key("old"));
    }

    #[test]
    fn qa_11_the_memory_store_deletes_a_value() {
        let (_clock, store) = store();
        now_or_never(store.set("k", b"v", Duration::from_secs(10)))
            .unwrap()
            .unwrap();
        now_or_never(store.delete("k")).unwrap().unwrap();
        assert_eq!(now_or_never(store.get("k")).unwrap(), Ok(None));
    }

    #[test]
    fn sto_8_increment_returns_the_time_that_remains() {
        let (clock, store) = store();
        let window = Duration::from_secs(60);
        let increment = || now_or_never(store.increment("c", window)).unwrap();
        assert_eq!(
            increment(),
            Ok(Counted {
                count: 1,
                remaining: window
            })
        );
        clock.advance(Duration::from_millis(20_500));
        assert_eq!(
            increment(),
            Ok(Counted {
                count: 2,
                remaining: Duration::from_millis(39_500)
            })
        );
        clock.advance(Duration::from_millis(39_500));
        assert_eq!(
            increment(),
            Ok(Counted {
                count: 1,
                remaining: window
            })
        );
    }

    #[test]
    fn qa_11_the_window_of_a_memory_counter_starts_at_the_first_increment() {
        let (clock, store) = store();
        let window = Duration::from_secs(60);
        let increment = || {
            now_or_never(store.increment("c", window))
                .unwrap()
                .map(|counted| counted.count)
        };
        assert_eq!(increment(), Ok(1));
        clock.advance(Duration::from_secs(59));
        assert_eq!(increment(), Ok(2));
        clock.advance(Duration::from_secs(1));
        assert_eq!(increment(), Ok(1));
    }

    /// The memory store for the conformance cases of a key that changes its kind (STO-8).
    struct Case;

    impl ConformanceCounters for Case {
        fn counters(&self, clock: Arc<dyn Clock>, _: Arc<dyn Entropy>) -> Arc<dyn KeyValue> {
            Arc::new(MemoryKeyValue::new(clock))
        }

        fn counter_rows(&self) -> BoxFuture<'_, u64> {
            unreachable!("the memory store has no table, and these cases count no rows")
        }
    }

    #[test]
    fn sto_8_an_increment_of_a_live_value_removes_it_and_starts_a_new_window() {
        now_or_never(
            conformance::sto_8_an_increment_of_a_live_value_removes_it_and_starts_a_new_window(
                Case,
            ),
        )
        .unwrap();
    }

    #[test]
    fn sto_8_an_increment_of_an_expired_value_removes_it_and_starts_a_new_window() {
        now_or_never(
            conformance::sto_8_an_increment_of_an_expired_value_removes_it_and_starts_a_new_window(
                Case,
            ),
        )
        .unwrap();
    }

    #[test]
    fn sto_8_a_set_on_a_counter_removes_the_count() {
        now_or_never(conformance::sto_8_a_set_on_a_counter_removes_the_count(
            Case,
        ))
        .unwrap();
    }

    #[test]
    fn sto_8_a_get_on_a_counter_gives_no_value() {
        now_or_never(conformance::sto_8_a_get_on_a_counter_gives_no_value(Case)).unwrap();
    }

    #[test]
    fn sto_8_a_delete_of_a_counter_removes_the_count_and_the_window() {
        now_or_never(
            conformance::sto_8_a_delete_of_a_counter_removes_the_count_and_the_window(Case),
        )
        .unwrap();
    }
}
