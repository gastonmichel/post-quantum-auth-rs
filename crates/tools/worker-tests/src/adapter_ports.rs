//! The ports of the Workers adapter (ADP-5). The functions of the runtime are fakes. Thus the
//! tests read no real clock and no real entropy, and they do not wait.

use core::future::{Future, poll_fn};
use core::pin::Pin;
use core::task::Poll;
use core::time::Duration;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use pqauth_core::ports::EntropyError;
use pqauth_core::{Auth, AuthBuilder, BaseUrl, NoBaseUrl, NoStore, Runtime as _, WithStore};
use pqauth_testkit::{MemoryKeyValue, MemoryStore, TestPorts, fixtures};
use pqauth_workers::WorkersRuntime;
use worker::js_sys::{Uint8Array, global};
use worker::wasm_bindgen::{JsCast as _, JsValue};

use crate::check::{Check, contains, equal};
use crate::database::message;
use crate::serve::Context;
use crate::stub::{Fake, FakeContext, Timers, property};

/// Sets `Date.now` to `milliseconds`.
fn clock(milliseconds: f64) -> Check<Fake> {
    let date = property(&global(), "Date")?;
    Fake::new(&date, "now", move |_, _| Ok(milliseconds.into()))
}

/// Polls `future` one time, and gives `true` if it completed.
pub(crate) async fn completes<F: Future + Unpin>(future: &mut F) -> bool {
    poll_fn(|cx| Poll::Ready(Pin::new(&mut *future).poll(cx).is_ready())).await
}

pub(crate) async fn adp_5_the_clock_is_the_function_date_now(_: Context) -> Check {
    let context = FakeContext::new()?;
    let runtime = WorkersRuntime::new(&context.context);
    let _fake = clock(1_796_460_191_123.0)?;
    let expected = Duration::from_millis(1_796_460_191_123);
    equal(&runtime.clock().now(), &expected)
}

pub(crate) async fn adp_5_the_entropy_source_is_the_function_get_random_values(
    _: Context,
) -> Check {
    let context = FakeContext::new()?;
    let entropy = WorkersRuntime::new(&context.context).entropy();
    let crypto = property(&global(), "crypto")?;
    let mut bytes = [0_u8; 4];
    {
        let _fake = Fake::new(&crypto, "getRandomValues", |buffer, _| {
            let array: Uint8Array = buffer.clone().dyn_into()?;
            for index in 0..array.length() {
                array.set_index(index, u8::try_from(index + 7).unwrap_or(0));
            }
            Ok(buffer)
        })?;
        equal(&entropy.fill(&mut bytes), &Ok(()))?;
        equal(&bytes, &[7, 8, 9, 10])?;
    }
    let _fake = Fake::new(&crypto, "getRandomValues", |_, _| Err("no entropy".into()))?;
    equal(&entropy.fill(&mut bytes), &Err(EntropyError))
}

/// `getRandomValues` refuses a buffer larger than 65,536 bytes. Thus the port calls it for each
/// part. An error of a subsequent part is an error of the port. The buffer is then not fully
/// written, and the caller must not use it.
pub(crate) async fn adp_5_an_error_in_the_second_part_of_the_entropy_is_an_error(
    _: Context,
) -> Check {
    const PART: u32 = 65_536;
    let context = FakeContext::new()?;
    let entropy = WorkersRuntime::new(&context.context).entropy();
    let crypto = property(&global(), "crypto")?;
    for (good_parts, expected) in [(2, Ok(())), (1, Err(EntropyError))] {
        let parts = Rc::<RefCell<Vec<u32>>>::default();
        let found = Rc::clone(&parts);
        let _fake = Fake::new(&crypto, "getRandomValues", move |buffer, _| {
            let array: Uint8Array = buffer.clone().dyn_into()?;
            found.borrow_mut().push(array.length());
            if array.length() > PART || found.borrow().len() > good_parts {
                return Err("no entropy".into());
            }
            array.fill(7, 0, array.length());
            Ok(buffer)
        })?;
        let mut bytes = vec![0_u8; 65_537];
        equal(&entropy.fill(&mut bytes), &expected)?;
        equal(&*parts.borrow(), &vec![PART, 1])?;
        equal(&bytes.iter().all(|byte| *byte == 7), &expected.is_ok())?;
    }
    Ok(())
}

pub(crate) async fn adp_5_the_timer_waits_for_the_duration(_: Context) -> Check {
    let context = FakeContext::new()?;
    let timer = WorkersRuntime::new(&context.context).timer();
    let timers = Timers::new()?;
    let mut sleep = timer.sleep(Duration::from_millis(1500));
    equal(&completes(&mut sleep).await, &false)?;
    equal(&timers.started(), &vec![1500.0])?;
    timers.fire()();
    equal(&completes(&mut sleep).await, &true)
}

pub(crate) async fn adp_5_a_dropped_sleep_stops_its_timer(_: Context) -> Check {
    let context = FakeContext::new()?;
    let timer = WorkersRuntime::new(&context.context).timer();
    let timers = Timers::new()?;
    let mut sleep = timer.sleep(Duration::from_secs(1));
    completes(&mut sleep).await;
    equal(&timers.stopped(), &0)?;
    drop(sleep);
    equal(&timers.stopped(), &1)
}

/// `setTimeout` gets a signed number of 32 bits, thus its maximum is 24.8 days. A longer sleep must
/// not end at that time.
pub(crate) async fn adp_5_a_sleep_longer_than_the_maximum_of_the_runtime_is_a_chain_of_timers(
    _: Context,
) -> Check {
    let context = FakeContext::new()?;
    let timer = WorkersRuntime::new(&context.context).timer();
    let timers = Timers::new()?;
    let days = Duration::from_hours(60 * 24);
    let maximum = f64::from(i32::MAX);
    let expected = [
        maximum,
        maximum,
        days.as_secs_f64() * 1000.0 - 2.0 * maximum,
    ];
    let mut sleep = timer.sleep(days);
    for count in 1..=expected.len() {
        equal(&completes(&mut sleep).await, &false)?;
        let started = expected.iter().copied().take(count).collect();
        equal(&timers.started(), &started)?;
        timers.end_current()?;
    }
    equal(&completes(&mut sleep).await, &true)?;
    equal(&timers.started().len(), &expected.len())
}

pub(crate) async fn adp_5_the_longest_duration_is_a_sleep_that_continues(_: Context) -> Check {
    let context = FakeContext::new()?;
    let timer = WorkersRuntime::new(&context.context).timer();
    let timers = Timers::new()?;
    let mut sleep = timer.sleep(Duration::MAX);
    equal(&completes(&mut sleep).await, &false)?;
    timers.end_current()?;
    equal(&completes(&mut sleep).await, &false)?;
    equal(&timers.started(), &vec![f64::from(i32::MAX); 2])?;
    // The drop stops the second timer. The first timer ended.
    drop(sleep);
    equal(&timers.stopped(), &1)
}

/// The timer must not end before the duration.
pub(crate) async fn adp_5_a_part_of_a_millisecond_rounds_up(_: Context) -> Check {
    let context = FakeContext::new()?;
    let timer = WorkersRuntime::new(&context.context).timer();
    for (duration, expected) in [
        (Duration::ZERO, 0.0),
        (Duration::from_nanos(1), 1.0),
        (Duration::from_micros(999), 1.0),
        (Duration::from_millis(1), 1.0),
        (Duration::from_micros(1_500_001), 1501.0),
    ] {
        let timers = Timers::new()?;
        let mut sleep = timer.sleep(duration);
        equal(&completes(&mut sleep).await, &false)?;
        equal(&(duration, timers.started()), &(duration, vec![expected]))?;
        timers.end_current()?;
        equal(&completes(&mut sleep).await, &true)?;
    }
    Ok(())
}

pub(crate) async fn adp_5_the_spawner_gives_the_task_to_wait_until(_: Context) -> Check {
    let context = FakeContext::new()?;
    let done = Rc::new(Cell::new(false));
    let flag = Rc::clone(&done);
    let spawner = WorkersRuntime::new(&context.context).spawner();
    spawner.spawn(Box::pin(async move { flag.set(true) }));
    equal(&context.complete().await?, &1)?;
    equal(&done.get(), &true)
}

pub(crate) async fn adp_5_the_blocking_port_runs_the_job_inline(_: Context) -> Check {
    let context = FakeContext::new()?;
    let blocking = WorkersRuntime::new(&context.context).blocking();
    let done = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&done);
    let mut run = blocking.run(Box::new(move || flag.store(true, Ordering::Relaxed)));
    equal(&completes(&mut run).await, &true)?;
    equal(&done.load(Ordering::Relaxed), &true)
}

type Builder = AuthBuilder<BaseUrl, WithStore<MemoryStore>>;
type Failure = Box<dyn std::error::Error>;

/// Configures the builder as an application does, with the URL `url` and no mailer.
fn configure(builder: AuthBuilder<NoBaseUrl, NoStore>, url: &str) -> Result<Builder, Failure> {
    let ports = TestPorts::new();
    Ok(builder
        .base_url(url)?
        .keyring(fixtures::keyring())
        .store(ports.store.clone())
        .key_value(MemoryKeyValue::new(Arc::new(ports.clock))))
}

/// Gives the text of the error of `auth`.
fn failure(auth: worker::Result<Auth>) -> Check<String> {
    match auth {
        Ok(_) => Err("the function gave an Auth value".to_owned()),
        Err(error) => Ok(message(error)),
    }
}

pub(crate) async fn adp_5_the_function_auth_gives_the_ports_of_the_runtime_to_the_builder(
    context: Context,
) -> Check {
    let fake = FakeContext::new()?;
    let auth = pqauth_workers::auth(&context.env, &fake.context, |builder| {
        let builder = configure(builder, fixtures::BASE_URL)?;
        Ok(builder.feature(crate::adapter::SignIn))
    });
    let auth = auth.map_err(message)?;
    equal(&auth.http_client().is_some(), &true)?;
    let _clock = clock(5000.0)?;
    equal(&auth.clock().now(), &Duration::from_secs(5))?;
    auth.spawner().spawn(Box::pin(async {}));
    equal(&fake.complete().await?, &1)
}

pub(crate) async fn adp_5_the_function_auth_gives_the_error_of_the_configuration(
    context: Context,
) -> Check {
    let fake = FakeContext::new()?;
    let auth = |url| {
        let configure = |builder| configure(builder, url);
        pqauth_workers::auth(&context.env, &fake.context, configure)
    };
    // The builder refuses the URL.
    contains(&failure(auth("http://app.example"))?, "URL")?;
    // The build refuses a configuration with no sign-in method (WS-3).
    contains(&failure(auth(fixtures::BASE_URL))?, "credentials")?;
    // An error of the runtime stays the same error, for example for a missing binding.
    let auth = pqauth_workers::auth(&context.env, &fake.context, |_| -> Result<Builder, _> {
        Err(worker::Error::from(JsValue::from("no binding")).into())
    });
    match auth {
        Err(worker::Error::JsError(text)) => equal(&text, &"no binding".to_owned()),
        Err(error) => Err(format!("the error is a different one: {error:?}")),
        Ok(_) => Err("the function gave an Auth value".to_owned()),
    }
}
