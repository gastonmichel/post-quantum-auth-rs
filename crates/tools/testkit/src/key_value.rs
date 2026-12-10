//! The key-value store in memory (STO-8).

use core::time::Duration;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use pqauth_core::ports::{BoxFuture, Clock, KeyValue, KvError};

#[derive(Debug)]
struct Entry {
    value: Vec<u8>,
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

    fn with_live_entries<T>(
        &self,
        f: impl FnOnce(&mut HashMap<String, Entry>, Duration) -> T,
    ) -> T {
        let now = self.clock.now();
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|_, entry| entry.expires_at > now);
        f(&mut entries, now)
    }
}

impl KeyValue for MemoryKeyValue {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, KvError>> {
        let value = self.with_live_entries(|entries, _| entries.get(key).map(|e| e.value.clone()));
        Box::pin(async move { Ok(value) })
    }

    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        ttl: Duration,
    ) -> BoxFuture<'a, Result<(), KvError>> {
        self.with_live_entries(|entries, now| {
            let entry = Entry {
                value: value.to_vec(),
                expires_at: now.saturating_add(ttl),
            };
            entries.insert(key.to_owned(), entry);
        });
        Box::pin(async { Ok(()) })
    }

    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), KvError>> {
        self.with_live_entries(|entries, _| entries.remove(key));
        Box::pin(async { Ok(()) })
    }

    fn increment<'a>(
        &'a self,
        key: &'a str,
        window: Duration,
    ) -> BoxFuture<'a, Result<u64, KvError>> {
        let count = self.with_live_entries(|entries, now| {
            let previous = entries
                .get(key)
                .and_then(|entry| <[u8; 8]>::try_from(entry.value.as_slice()).ok())
                .map(u64::from_be_bytes);
            let expires_at = match (previous, entries.get(key)) {
                (Some(_), Some(entry)) => entry.expires_at,
                _ => now.saturating_add(window),
            };
            let count = previous.unwrap_or(0).saturating_add(1);
            let value = count.to_be_bytes().to_vec();
            entries.insert(key.to_owned(), Entry { value, expires_at });
            count
        });
        Box::pin(async move { Ok(count) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FakeClock, now_or_never};
    use pqauth_core::ports::KeyValue;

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
    fn qa_11_the_memory_store_deletes_a_value() {
        let (_clock, store) = store();
        now_or_never(store.set("k", b"v", Duration::from_secs(10)))
            .unwrap()
            .unwrap();
        now_or_never(store.delete("k")).unwrap().unwrap();
        assert_eq!(now_or_never(store.get("k")).unwrap(), Ok(None));
    }

    #[test]
    fn qa_11_the_window_of_a_memory_counter_starts_at_the_first_increment() {
        let (clock, store) = store();
        let window = Duration::from_secs(60);
        let increment = || now_or_never(store.increment("c", window)).unwrap();
        assert_eq!(increment(), Ok(1));
        clock.advance(Duration::from_secs(59));
        assert_eq!(increment(), Ok(2));
        clock.advance(Duration::from_secs(1));
        assert_eq!(increment(), Ok(1));
    }
}
