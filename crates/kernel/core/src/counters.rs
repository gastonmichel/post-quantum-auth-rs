//! The counters of the kernel over the `KeyValue` port, with local counters
//! as the fallback (STO-8).
//!
//! The application must select a counter store: the builder has no default
//! (STO-8). When the store is not available, the instance uses its local
//! counters until the store is available again. Thus the limits become
//! weaker, but they are always present.

use core::time::Duration;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use crate::ports::{self, Clock, KeyValue};

/// The maximum count of keys in the local counters.
pub(crate) const LOCAL_CAPACITY: usize = 10_000;

/// The result of an operation on the counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Counted<T> {
    /// The value.
    pub(crate) value: T,
    /// `true` when the key-value store stopped: this operation used the
    /// local counters, and the operation before it used the store.
    pub(crate) outage: bool,
}

/// The counters of the kernel (STO-8).
pub(crate) struct Counters {
    shared: Option<Arc<dyn KeyValue>>,
    local: Local,
    down: AtomicBool,
}

impl Counters {
    pub(crate) fn new(shared: Option<Arc<dyn KeyValue>>, clock: Arc<dyn Clock>) -> Self {
        Self {
            shared,
            local: Local::new(clock, LOCAL_CAPACITY),
            down: AtomicBool::new(false),
        }
    }

    /// Records if the store answered. Gives `true` only when the store stops.
    fn stopped(&self, answered: bool) -> bool {
        if answered {
            self.down.store(false, Ordering::Relaxed);
            false
        } else {
            !self.down.swap(true, Ordering::Relaxed)
        }
    }

    /// Adds one to the counter of `key` and gives the new count and the time
    /// that remains in the window.
    pub(crate) async fn increment(&self, key: &str, window: Duration) -> Counted<ports::Counted> {
        if let Some(shared) = &self.shared {
            if let Ok(value) = shared.increment(key, window).await {
                return Counted {
                    value,
                    outage: self.stopped(true),
                };
            }
            return Counted {
                value: self.local.increment(key, window),
                outage: self.stopped(false),
            };
        }
        Counted {
            value: self.local.increment(key, window),
            outage: false,
        }
    }

    /// Gives the value of `key`.
    pub(crate) async fn get(&self, key: &str) -> Counted<Option<Vec<u8>>> {
        if let Some(shared) = &self.shared {
            if let Ok(value) = shared.get(key).await {
                return Counted {
                    value,
                    outage: self.stopped(true),
                };
            }
            return Counted {
                value: self.local.get(key),
                outage: self.stopped(false),
            };
        }
        Counted {
            value: self.local.get(key),
            outage: false,
        }
    }

    /// Sets the value of `key` for `ttl`.
    pub(crate) async fn set(&self, key: &str, value: &[u8], ttl: Duration) -> Counted<()> {
        if let Some(shared) = &self.shared {
            if shared.set(key, value, ttl).await.is_ok() {
                return Counted {
                    value: (),
                    outage: self.stopped(true),
                };
            }
            self.local.set(key, value, ttl);
            return Counted {
                value: (),
                outage: self.stopped(false),
            };
        }
        self.local.set(key, value, ttl);
        Counted {
            value: (),
            outage: false,
        }
    }
}

impl Counters {
    /// Removes the value of `key`.
    pub(crate) async fn delete(&self, key: &str) -> Counted<()> {
        self.local.delete(key);
        let outage = match &self.shared {
            Some(shared) => self.stopped(shared.delete(key).await.is_ok()),
            None => false,
        };
        Counted { value: (), outage }
    }
}

/// What a key holds: a value or a counter, not the two (STO-8).
enum Held {
    Value(Vec<u8>),
    Counter(u64),
}

struct Entry {
    held: Held,
    expires_at: Duration,
}

/// The local counters: a map in memory with a maximum count of keys.
struct Local {
    clock: Arc<dyn Clock>,
    capacity: usize,
    entries: Mutex<HashMap<String, Entry>>,
}

impl Local {
    fn new(clock: Arc<dyn Clock>, capacity: usize) -> Self {
        Self {
            clock,
            capacity,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Calls `f` with the entries after it removes the expired entry of `key`.
    ///
    /// When `adds` is `true` and the map is full, this function removes all
    /// expired entries. If the map is still full, it removes the entry that
    /// expires first.
    fn with_entries<T>(
        &self,
        key: &str,
        adds: bool,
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
        if adds && !entries.contains_key(key) && entries.len() >= self.capacity {
            entries.retain(|_, entry| entry.expires_at > now);
            let first = entries
                .iter()
                .min_by_key(|(_, entry)| entry.expires_at)
                .map(|(key, _)| key.clone());
            if let (Some(first), true) = (first, entries.len() >= self.capacity) {
                entries.remove(&first);
            }
        }
        f(&mut entries, now)
    }

    fn increment(&self, key: &str, window: Duration) -> ports::Counted {
        self.with_entries(key, true, |entries, now| {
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
            ports::Counted {
                count,
                remaining: expires_at.saturating_sub(now),
            }
        })
    }

    fn get(&self, key: &str) -> Option<Vec<u8>> {
        self.with_entries(key, false, |entries, _| match &entries.get(key)?.held {
            Held::Value(value) => Some(value.clone()),
            Held::Counter(_) => None,
        })
    }

    fn set(&self, key: &str, value: &[u8], ttl: Duration) {
        self.with_entries(key, true, |entries, now| {
            entries.insert(
                key.to_owned(),
                Entry {
                    held: Held::Value(value.to_vec()),
                    expires_at: now.saturating_add(ttl),
                },
            );
        });
    }

    fn delete(&self, key: &str) {
        self.with_entries(key, false, |entries, _| entries.remove(key));
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TestClock(AtomicU64);

    impl Clock for TestClock {
        fn now(&self) -> Duration {
            Duration::from_secs(self.0.load(Ordering::SeqCst))
        }
    }

    fn local(capacity: usize) -> (Arc<TestClock>, Local) {
        let clock = Arc::new(TestClock(AtomicU64::new(1_000)));
        (clock.clone(), Local::new(clock, capacity))
    }

    /// Gives the count of the counter `key`, or `None` only if the map does not have the key.
    /// It changes nothing in the map.
    fn count(local: &Local, key: &str) -> Option<u64> {
        let entries = local.entries.lock().unwrap();
        entries.get(key).map(|entry| match entry.held {
            Held::Counter(count) => count,
            Held::Value(_) => panic!("{key} holds a value"),
        })
    }

    #[test]
    fn sto_8_the_local_counters_keep_a_bounded_count_of_keys() {
        let (_clock, local) = local(3);
        for n in 0..10 {
            local.increment(&format!("k{n}"), Duration::from_secs(60 + n));
        }
        assert_eq!(local.len(), 3);
        assert_eq!(count(&local, "k9"), Some(1));
        assert_eq!(count(&local, "k0"), None);
    }

    #[test]
    fn sto_8_a_full_local_store_removes_the_expired_keys_first() {
        let (clock, local) = local(2);
        local.increment("short", Duration::from_secs(1));
        local.increment("long", Duration::from_secs(60));
        clock.0.store(1_005, Ordering::SeqCst);
        local.increment("new", Duration::from_secs(60));
        assert_eq!(count(&local, "long"), Some(1));
        assert_eq!(count(&local, "short"), None);
    }

    #[test]
    fn sto_8_the_window_of_a_local_counter_starts_at_the_first_increment() {
        let (clock, local) = local(8);
        assert_eq!(local.increment("c", Duration::from_secs(60)).count, 1);
        clock.0.store(1_059, Ordering::SeqCst);
        assert_eq!(local.increment("c", Duration::from_secs(60)).count, 2);
        clock.0.store(1_060, Ordering::SeqCst);
        assert_eq!(local.increment("c", Duration::from_secs(60)).count, 1);
    }

    #[test]
    fn sto_8_a_value_that_the_local_counters_set_can_be_read() {
        let (_clock, local) = local(8);
        local.set("lock", b"end", Duration::from_secs(60));
        assert_eq!(local.get("lock"), Some(b"end".to_vec()));
    }

    /// Values with 8 bytes, with a different length, and with no bytes.
    const VALUES: [&[u8]; 3] = [&7_u64.to_be_bytes(), b"one", b""];

    #[test]
    fn sto_8_an_increment_of_a_live_local_value_starts_a_new_window_at_one() {
        for value in VALUES {
            let (clock, local) = local(8);
            let window = Duration::from_secs(60);
            local.set("k", value, Duration::from_secs(10));
            clock.0.store(1_005, Ordering::SeqCst);
            let counted = local.increment("k", window);
            assert_eq!((counted.count, counted.remaining), (1, window), "{value:?}");
            assert_eq!(local.get("k"), None, "{value:?}");
            assert_eq!(local.increment("k", window).count, 2, "{value:?}");
        }
    }

    #[test]
    fn sto_8_an_increment_of_an_expired_local_value_starts_a_new_window_at_one() {
        for value in VALUES {
            let (clock, local) = local(8);
            let window = Duration::from_secs(60);
            local.set("k", value, Duration::from_secs(10));
            clock.0.store(1_010, Ordering::SeqCst);
            let counted = local.increment("k", window);
            assert_eq!((counted.count, counted.remaining), (1, window), "{value:?}");
            assert_eq!(local.get("k"), None, "{value:?}");
            assert_eq!(local.increment("k", window).count, 2, "{value:?}");
        }
    }

    #[test]
    fn sto_8_a_set_on_a_local_counter_removes_the_count() {
        for value in VALUES {
            let (_clock, local) = local(8);
            let window = Duration::from_secs(60);
            local.increment("k", window);
            local.increment("k", window);
            local.set("k", value, Duration::from_secs(10));
            assert_eq!(local.get("k").as_deref(), Some(value));
            let counted = local.increment("k", window);
            assert_eq!((counted.count, counted.remaining), (1, window), "{value:?}");
        }
    }

    #[test]
    fn sto_8_a_get_on_a_local_counter_gives_no_value() {
        let (_clock, local) = local(8);
        local.increment("k", Duration::from_secs(60));
        assert_eq!(local.get("k"), None);
        assert_eq!(local.increment("k", Duration::from_secs(60)).count, 2);
    }

    #[test]
    fn sto_8_a_delete_of_a_local_counter_removes_the_count_and_the_window() {
        let (clock, local) = local(8);
        let window = Duration::from_secs(60);
        local.increment("k", window);
        clock.0.store(1_020, Ordering::SeqCst);
        assert_eq!(local.increment("k", window).count, 2);
        local.delete("k");
        let counted = local.increment("k", window);
        assert_eq!((counted.count, counted.remaining), (1, window));
    }

    #[test]
    fn sto_8_a_read_of_a_new_key_in_a_full_local_store_removes_no_key() {
        let (_clock, local) = local(2);
        local.increment("a", Duration::from_secs(60));
        local.increment("b", Duration::from_secs(120));
        assert_eq!(local.get("absent"), None);
        assert_eq!(local.len(), 2);
        assert_eq!(count(&local, "a"), Some(1));
    }

    #[test]
    fn sto_8_an_increment_of_a_present_key_in_a_full_local_store_removes_no_key() {
        let (_clock, local) = local(2);
        local.increment("a", Duration::from_secs(60));
        local.increment("b", Duration::from_secs(120));
        assert_eq!(local.increment("b", Duration::from_secs(120)).count, 2);
        assert_eq!(local.len(), 2);
        assert_eq!(count(&local, "a"), Some(1));
    }

    #[test]
    fn sto_8_a_full_local_store_removes_each_key_that_expires_at_the_time_of_the_add() {
        let (clock, local) = local(3);
        local.increment("a", Duration::from_secs(5));
        local.increment("b", Duration::from_secs(5));
        local.increment("c", Duration::from_secs(60));
        clock.0.store(1_005, Ordering::SeqCst);
        local.increment("d", Duration::from_secs(60));
        assert_eq!(local.len(), 2);
    }
}
