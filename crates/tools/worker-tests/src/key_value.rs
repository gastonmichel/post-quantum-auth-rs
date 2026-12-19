//! The key-value store of `pqauth-kv-workers` (STO-8, QA-3): the counter cases of the conformance
//! suite with no change of a case, and the tests of the Durable Object.
//!
//! Each test has its own object, with the number of the test.

use core::time::Duration;
use std::sync::Arc;

use pqauth_core::ports::{BoxFuture, Clock, Counted, Entropy, KeyValue as _, KvError};
use pqauth_kv_workers::{WorkersKeyValue, counter_rows};
use pqauth_testkit::conformance::ConformanceCounters;
use pqauth_testkit::{FakeClock, FakeEntropy, fixtures};
use worker::Env;

use crate::check::{Check, equal};
use crate::database::message;
use crate::kernel_races::text;
use crate::races::race_of;
use crate::serve::Context;

/// The binding of the Durable Object of the counters.
const BINDING: &str = "COUNTERS";

/// The start of the name of each operation of this module.
pub(crate) const PREFIX: &str = "key_value_";

/// The life of a lock in these tests. It is the default of ARC-7.
const LOCK: Duration = Duration::from_mins(15);

/// The name of the object of the test `index`.
fn object(index: &str) -> String {
    format!("test-{index}")
}

/// Makes a store on the object of the test `index`.
fn store(
    env: &Env,
    index: &str,
    clock: Arc<dyn Clock>,
    entropy: Arc<dyn Entropy>,
) -> Check<WorkersKeyValue> {
    let namespace = env.durable_object(BINDING).map_err(message)?;
    let store = WorkersKeyValue::with_object(namespace, &object(index), clock, entropy);
    Ok(store)
}

/// Makes a store with a clock that starts at `start`.
fn store_at(context: &Context, start: Duration) -> Check<(FakeClock, WorkersKeyValue)> {
    let clock = FakeClock::new(start);
    let entropy = Arc::new(FakeEntropy::with_seed(7));
    let index = context.index.to_string();
    let store = store(&context.env, &index, Arc::new(clock.clone()), entropy)?;
    Ok((clock, store))
}

/// Gives the count of the rows of the object `name`, also the expired rows.
async fn rows(context: &Context, name: &str) -> Check<u64> {
    let namespace = context.env.durable_object(BINDING).map_err(message)?;
    counter_rows(namespace, name).await.map_err(text)
}

/// Gives the count of the rows of the object of the test.
async fn own_rows(context: &Context) -> Check<u64> {
    rows(context, &object(&context.index.to_string())).await
}

/// The store of one case.
struct Case(Context);

impl Case {
    fn store(&self, clock: Arc<dyn Clock>, entropy: Arc<dyn Entropy>) -> WorkersKeyValue {
        let store = store(&self.0.env, &self.0.index.to_string(), clock, entropy);
        let Ok(store) = store else {
            unreachable!("the runtime has the object of the counters");
        };
        store
    }
}

impl ConformanceCounters for Case {
    #[expect(
        clippy::arc_with_non_send_sync,
        reason = "the port has no Send bound on wasm32 (ARC-3)"
    )]
    fn counters(
        &self,
        clock: Arc<dyn Clock>,
        entropy: Arc<dyn Entropy>,
    ) -> Arc<dyn pqauth_core::ports::KeyValue> {
        Arc::new(self.store(clock, entropy))
    }

    fn counter_rows(&self) -> BoxFuture<'_, u64> {
        Box::pin(async move {
            let rows = own_rows(&self.0).await;
            assert_eq!(rows.as_ref().err(), None);
            rows.unwrap_or(0)
        })
    }
}

/// Makes a test of each case. The names of the cases are the names of the tests on D1, thus a test
/// here has its own name. The test `$all` shows that no case is missing.
macro_rules! cases {
    ($all:ident; $($name:ident = $case:ident),* $(,)?) => {
        $(
            pub(crate) async fn $name(context: Context) -> Check {
                pqauth_testkit::conformance::$case(Case(context)).await;
                Ok(())
            }
        )*

        pub(crate) async fn $all(_: Context) -> Check {
            let mut found = vec![$(stringify!($case)),*];
            let mut expected = pqauth_testkit::conformance::COUNTER_CASES.to_vec();
            found.sort_unstable();
            expected.sort_unstable();
            equal(&found, &expected)
        }
    };
}

cases! { qa_3_the_object_runs_each_case_of_the_counter_suite;
    sto_8_object_increment_counts_in_the_window_and_gives_the_time_that_remains =
        sto_8_increment_counts_in_the_window_and_gives_the_time_that_remains,
    sto_8_object_concurrent_increments_give_each_count_one_time =
        sto_8_concurrent_increments_give_each_count_one_time,
    sto_8_object_a_value_stays_until_it_expires_and_delete_removes_it =
        sto_8_a_value_stays_until_it_expires_and_delete_removes_it,
    sto_8_object_a_selected_write_deletes_a_maximum_of_100_expired_rows =
        sto_8_a_selected_write_deletes_a_maximum_of_100_expired_rows,
}

/// Runs the operation of one request, and gives its result as text.
pub(crate) async fn call(env: &Env, index: &str, operation: &str, number: &str) -> Check<String> {
    let clock = Arc::new(FakeClock::new(fixtures::START));
    let seed = number.parse().map_err(text)?;
    let store = store(env, index, clock, Arc::new(FakeEntropy::with_seed(seed)))?;
    match operation.strip_prefix(PREFIX) {
        Some("increment") => {
            let counted = store.increment("pqauth:rate:a", LOCK).await;
            let counted = counted.map_err(text)?;
            equal(&counted.remaining, &LOCK)?;
            Ok(format!("{:03}", counted.count))
        }
        // The kernel takes a lock with these two calls (ARC-7).
        Some("lock") => {
            let claim = store.increment("pqauth:lock-claim:a", LOCK).await;
            if claim.map_err(text)?.count != 1 {
                return Ok("refused".to_owned());
            }
            let set = store.set("pqauth:lock:a", b"end", LOCK).await;
            set.map_err(text)?;
            Ok("locked".to_owned())
        }
        _ => Err(format!("no operation {operation}")),
    }
}

/// Each request to the Worker has its own store. All of them use one object.
pub(crate) async fn sto_8_increments_of_many_requests_give_the_exact_count(
    context: Context,
) -> Check {
    let found = race_of(&context, "key_value_increment", 100).await?;
    let expected: Vec<String> = (1..=100).map(|count| format!("{count:03}")).collect();
    equal(&found, &expected)?;
    let (_, store) = store_at(&context, fixtures::START)?;
    let next = store.increment("pqauth:rate:a", LOCK).await;
    equal(&next.map(|counted| counted.count), &Ok(101))
}

pub(crate) async fn sto_8_one_of_the_requests_at_the_same_time_gets_the_lock(
    context: Context,
) -> Check {
    let mut expected = vec!["locked".to_owned()];
    expected.extend((1..8).map(|_| "refused".to_owned()));
    equal(&race_of(&context, "key_value_lock", 8).await?, &expected)?;
    let (clock, store) = store_at(&context, fixtures::START)?;
    clock.advance(LOCK.saturating_sub(Duration::from_micros(1)));
    let lock = store.get("pqauth:lock:a").await;
    equal(&lock, &Ok(Some(b"end".to_vec())))?;
    let claim = store.increment("pqauth:lock-claim:a", LOCK).await;
    // Each of the 8 requests claimed the lock.
    equal(&claim.map(|counted| counted.count), &Ok(9))?;
    clock.advance(Duration::from_micros(1));
    equal(&store.get("pqauth:lock:a").await, &Ok(None))?;
    let claim = store.increment("pqauth:lock-claim:a", LOCK).await;
    equal(&claim.map(|counted| counted.count), &Ok(1))
}

/// The time is the time of the clock port. The two start times are not near the real time, thus an
/// object that reads its own clock gives a different result.
pub(crate) async fn sto_8_a_counter_expires_at_the_exact_time_of_the_clock_port(
    context: Context,
) -> Check {
    let window = Duration::from_secs(60);
    for start in [1_000, 4_102_444_800] {
        let key = format!("pqauth:rate:{start}");
        let (clock, store) = store_at(&context, Duration::from_secs(start))?;
        let counted = |count, remaining| Ok(Counted { count, remaining });
        equal(&store.increment(&key, window).await, &counted(1, window))?;
        clock.advance(Duration::from_micros(59_999_999));
        let last = counted(2, Duration::from_micros(1));
        equal(&store.increment(&key, window).await, &last)?;
        clock.advance(Duration::from_micros(1));
        equal(&store.increment(&key, window).await, &counted(1, window))?;
    }
    Ok(())
}

/// The life of the entry is 1 second. Workers KV has a minimum of 60 seconds.
pub(crate) async fn sto_8_a_cache_entry_is_there_for_each_request_until_its_exact_time(
    context: Context,
) -> Check {
    let life = Duration::from_secs(1);
    let (_, writer) = store_at(&context, fixtures::START)?;
    let (clock, reader) = store_at(&context, fixtures::START)?;
    let every_byte: Vec<u8> = (0..=u8::MAX).cycle().take(64 * 1024).collect();
    for (key, value) in [("pqauth:cache:a", every_byte), ("pqauth:cache:b", vec![])] {
        writer.set(key, b"old", life).await.map_err(text)?;
        writer.set(key, &value, life).await.map_err(text)?;
        let found = reader.get(key).await;
        // The assertion does not write the value, because it is long.
        equal(&(found == Ok(Some(value))), &true)?;
    }
    clock.advance(life);
    equal(&reader.get("pqauth:cache:a").await, &Ok(None))?;
    equal(&reader.get("pqauth:cache:b").await, &Ok(None))
}

/// A key contains an identifier that the client sent (ARC-7).
pub(crate) async fn sto_8_a_key_can_have_each_character(context: Context) -> Check {
    let (_, store) = store_at(&context, fixtures::START)?;
    let keys = [
        "",
        "pqauth:failures:ada@example.com",
        "pqauth:failures:ADA@example.com",
        "pqauth:rate:default:2001:db8::/64",
        "pqauth:failures:a'); DELETE FROM pqauth_counters; --",
        "pqauth:failures:\"a\"\\?/%20#\n",
        "pqauth:failures:\u{e9}\u{1f511}",
        "pqauth:failures:e\u{301}\u{1f511}",
    ];
    for count in [1, 2] {
        for key in keys {
            let found = store.increment(key, LOCK).await;
            let found = found.map(|counted| counted.count);
            equal(&(key, found), &(key, Ok(count)))?;
        }
    }
    let rows = u64::try_from(keys.len()).map_err(text)?;
    equal(&own_rows(&context).await?, &rows)
}

/// JavaScript has no exact number above 2^53 - 1. The kernel then uses its local counters.
pub(crate) async fn sto_8_the_store_is_not_available_for_a_time_that_is_not_exact(
    context: Context,
) -> Check {
    let (_, store) = store_at(&context, Duration::from_micros((1 << 53) - 1))?;
    let window = Duration::from_micros(1);
    let found = store.increment("pqauth:rate:a", window).await;
    equal(&found, &Err(KvError::Unavailable))?;
    let found = store.set("pqauth:lock:a", b"end", window).await;
    equal(&found, &Err(KvError::Unavailable))?;
    equal(&own_rows(&context).await?, &0)
}

/// The store of an application has one object for all the keys, and the application gives no name.
pub(crate) async fn sto_8_two_stores_of_an_application_use_one_object(context: Context) -> Check {
    let store = || -> Check<WorkersKeyValue> {
        let namespace = context.env.durable_object(BINDING).map_err(message)?;
        let clock = Arc::new(FakeClock::new(fixtures::START));
        let entropy = Arc::new(FakeEntropy::with_seed(7));
        Ok(WorkersKeyValue::new(namespace, clock, entropy))
    };
    let (one, two) = (store()?, store()?);
    let first = one.increment("pqauth:rate:a", LOCK).await;
    equal(&first.map(|counted| counted.count), &Ok(1))?;
    let second = two.increment("pqauth:rate:a", LOCK).await;
    equal(&second.map(|counted| counted.count), &Ok(2))?;
    two.increment("pqauth:rate:b", LOCK).await.map_err(text)?;
    equal(&rows(&context, "pqauth").await?, &2)
}

/// The object gives an error for a command that it does not know, and it does not stop.
pub(crate) async fn sto_8_the_object_refuses_an_unknown_command(context: Context) -> Check {
    let (_, store) = store_at(&context, fixtures::START)?;
    let namespace = context.env.durable_object(BINDING).map_err(message)?;
    let name = object(&context.index.to_string());
    let stub = namespace.get_by_name(&name).map_err(message)?;
    let response = stub.fetch_with_str("http://object/increment").await;
    equal(&response.map_err(message)?.status_code(), &400)?;
    let found = store.increment("pqauth:rate:a", LOCK).await;
    equal(&found.map(|counted| counted.count), &Ok(1))
}
