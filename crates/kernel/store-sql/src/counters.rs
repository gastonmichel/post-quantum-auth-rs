//! The SQL counter store that all SQL store crates share (STO-8).
//!
//! A store crate gives a small [`CounterDriver`] that runs the `.sql` files on the
//! table `pqauth_counters`. [`SqlKeyValue`] makes the `KeyValue` port from the
//! driver, the clock and the entropy source. A time is a count of Unix
//! microseconds (STO-4).

use core::time::Duration;
use std::sync::Arc;

use pqauth_core::ports::{
    BoxFuture, Clock, Counted, Entropy, KeyValue, KvError, MaybeSend, MaybeSync,
};

/// About 1 of this count of counter writes also deletes expired rows (STO-8).
pub const CLEANUP_ONE_IN: u32 = 100;

/// The maximum count of expired rows that one counter write deletes (STO-8).
pub const CLEANUP_LIMIT: i64 = 100;

/// The statements of a SQL counter store on the table `pqauth_counters` (STO-8).
///
/// Each time is a count of Unix microseconds (STO-4).
pub trait CounterDriver: MaybeSend + MaybeSync + 'static {
    /// Adds one to the counter `key` in one atomic upsert. When the window of the
    /// row ended at `now`, the count starts again at one, and the window ends at
    /// `window_end`. A row that holds a value, live or expired, loses the value and
    /// starts a new window in the same way. Gives the count and the end of the
    /// window of the row.
    fn increment<'a>(
        &'a self,
        key: &'a str,
        now: i64,
        window_end: i64,
    ) -> BoxFuture<'a, Result<(i64, i64), KvError>>;

    /// Gives the value of `key`, if the row did not expire at `now`.
    fn get<'a>(&'a self, key: &'a str, now: i64)
    -> BoxFuture<'a, Result<Option<Vec<u8>>, KvError>>;

    /// Sets the value of `key`. The row expires at `expires_at`.
    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        expires_at: i64,
    ) -> BoxFuture<'a, Result<(), KvError>>;

    /// Deletes the row of `key`.
    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), KvError>>;

    /// Deletes a maximum of `limit` rows that expired at `now`.
    fn delete_expired(&self, now: i64, limit: i64) -> BoxFuture<'_, Result<(), KvError>>;
}

/// The `KeyValue` port of a SQL counter store (STO-8).
pub struct SqlKeyValue<D> {
    driver: D,
    clock: Arc<dyn Clock>,
    entropy: Arc<dyn Entropy>,
}

impl<D: CounterDriver> SqlKeyValue<D> {
    /// Makes the port on `driver`. The port reads the time from `clock`, and it
    /// uses `entropy` to select the writes that also delete expired rows.
    #[must_use]
    pub fn new(driver: D, clock: Arc<dyn Clock>, entropy: Arc<dyn Entropy>) -> Self {
        Self {
            driver,
            clock,
            entropy,
        }
    }

    fn now(&self) -> i64 {
        micros(self.clock.now())
    }

    /// Deletes some expired rows, if the entropy source selects this write (STO-8).
    ///
    /// The counter write is complete before this step. Thus an error here does
    /// not change the result of the write.
    async fn clean(&self, now: i64) {
        if cleanup_selected(&*self.entropy) {
            let _ = self.driver.delete_expired(now, CLEANUP_LIMIT).await;
        }
    }
}

impl<D: CounterDriver> KeyValue for SqlKeyValue<D> {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, KvError>> {
        Box::pin(async move { self.driver.get(key, self.now()).await })
    }

    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        ttl: Duration,
    ) -> BoxFuture<'a, Result<(), KvError>> {
        Box::pin(async move {
            let now = self.now();
            self.driver
                .set(key, value, now.saturating_add(micros(ttl)))
                .await?;
            self.clean(now).await;
            Ok(())
        })
    }

    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), KvError>> {
        self.driver.delete(key)
    }

    fn increment<'a>(
        &'a self,
        key: &'a str,
        window: Duration,
    ) -> BoxFuture<'a, Result<Counted, KvError>> {
        Box::pin(async move {
            let now = self.now();
            let (count, window_end) = self
                .driver
                .increment(key, now, now.saturating_add(micros(window)))
                .await?;
            self.clean(now).await;
            Ok(Counted {
                count: u64::try_from(count).unwrap_or(0),
                remaining: Duration::from_micros(
                    u64::try_from(window_end.saturating_sub(now)).unwrap_or(0),
                ),
            })
        })
    }
}

/// Gives a duration as a count of microseconds, with a maximum of `i64::MAX`.
fn micros(duration: Duration) -> i64 {
    i64::try_from(duration.as_micros()).unwrap_or(i64::MAX)
}

/// Gives `true` for about 1 of [`CLEANUP_ONE_IN`] calls (STO-8).
///
/// The entropy source makes the selection. Thus a test controls it. If the
/// source fails, the write deletes nothing.
fn cleanup_selected(entropy: &dyn Entropy) -> bool {
    let mut bytes = [0_u8; 4];
    entropy.fill(&mut bytes).is_ok() && u32::from_le_bytes(bytes) % CLEANUP_ONE_IN == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqauth_testkit::FakeEntropy;

    #[test]
    fn sto_8_about_1_of_100_counter_writes_also_deletes_expired_rows() {
        let entropy = FakeEntropy::with_seed(7);
        let selected = (0..10_000).filter(|_| cleanup_selected(&entropy)).count();
        assert!((70..=130).contains(&selected), "{selected}");
    }
}
