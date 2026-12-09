//! The future alias, `MaybeSend`, `MaybeSync`, and the `Entropy`, `Clock` and
//! `HttpClient` port traits of pqauth (ARC-3).
//!
//! This crate is the only place that knows about the `Send` split. On native
//! targets, a port future is `Send`. On wasm32, a port future is not `Send`,
//! because a Workers future holds JavaScript values.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use core::future::Future;
use core::pin::Pin;

/// The future that a port method returns. On native targets, it is `Send`.
#[cfg(not(target_arch = "wasm32"))]
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The future that a port method returns. On wasm32, it is not `Send`.
#[cfg(target_arch = "wasm32")]
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// A bound that is equal to `Send` on native targets.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSend: Send {}

#[cfg(not(target_arch = "wasm32"))]
impl<T: Send + ?Sized> MaybeSend for T {}

/// A bound that is empty on wasm32.
#[cfg(target_arch = "wasm32")]
pub trait MaybeSend {}

#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSend for T {}

/// A bound that is equal to `Sync` on native targets.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSync: Sync {}

#[cfg(not(target_arch = "wasm32"))]
impl<T: Sync + ?Sized> MaybeSync for T {}

/// A bound that is empty on wasm32.
#[cfg(target_arch = "wasm32")]
pub trait MaybeSync {}

#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSync for T {}

/// The port for cryptographic random bytes.
///
/// The system source can fail. Thus `fill` returns a `Result`, and an
/// implementation must not panic (POL-8).
pub trait Entropy: MaybeSend + MaybeSync {
    /// Fills `dest` with random bytes.
    ///
    /// # Errors
    ///
    /// Returns `EntropyError` if the source cannot supply the bytes.
    fn fill(&self, dest: &mut [u8]) -> Result<(), EntropyError>;
}

/// The entropy source cannot supply random bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntropyError;

impl core::fmt::Display for EntropyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("the entropy source cannot supply random bytes")
    }
}

impl std::error::Error for EntropyError {}

/// The port for the current time.
///
/// `SystemTime::now` panics on wasm32. Thus pqauth reads the time only from
/// this port.
pub trait Clock: MaybeSend + MaybeSync {
    /// Returns the current time as the duration since the Unix epoch.
    fn now(&self) -> core::time::Duration;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(target_arch = "wasm32"))]
    fn is_send<T: Send + ?Sized>() {}

    #[cfg(not(target_arch = "wasm32"))]
    fn is_sync<T: Sync + ?Sized>() {}

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn arc_3_a_box_future_is_send_on_native_targets() {
        is_send::<BoxFuture<'static, ()>>();
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn arc_3_maybe_send_and_maybe_sync_mean_send_and_sync_on_native_targets() {
        fn is_send_and_sync<T: MaybeSend + MaybeSync + ?Sized>() {
            is_send::<T>();
            is_sync::<T>();
        }
        is_send_and_sync::<u8>();
    }

    struct FixedEntropy(u8);

    impl Entropy for FixedEntropy {
        fn fill(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
            dest.fill(self.0);
            Ok(())
        }
    }

    struct FailedEntropy;

    impl Entropy for FailedEntropy {
        fn fill(&self, _dest: &mut [u8]) -> Result<(), EntropyError> {
            Err(EntropyError)
        }
    }

    #[test]
    fn arc_3_entropy_is_an_object_safe_port() {
        let entropy: std::sync::Arc<dyn Entropy> = std::sync::Arc::new(FixedEntropy(9));
        let mut bytes = [0_u8; 4];
        entropy.fill(&mut bytes).unwrap();
        assert_eq!(bytes, [9, 9, 9, 9]);
    }

    #[test]
    fn arc_3_entropy_returns_its_error_and_does_not_panic() {
        let entropy: &dyn Entropy = &FailedEntropy;
        assert_eq!(entropy.fill(&mut [0_u8; 4]), Err(EntropyError));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn arc_3_an_entropy_port_is_send_and_sync_on_native_targets() {
        is_send::<dyn Entropy>();
        is_sync::<dyn Entropy>();
    }

    struct FixedClock(core::time::Duration);

    impl Clock for FixedClock {
        fn now(&self) -> core::time::Duration {
            self.0
        }
    }

    #[test]
    fn arc_3_clock_is_an_object_safe_port() {
        let since_epoch = core::time::Duration::from_micros(1_796_479_391_000_000);
        let clock: std::sync::Arc<dyn Clock> = std::sync::Arc::new(FixedClock(since_epoch));
        assert_eq!(clock.now(), since_epoch);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn arc_3_a_clock_port_is_send_and_sync_on_native_targets() {
        is_send::<dyn Clock>();
        is_sync::<dyn Clock>();
    }

    #[cfg(target_arch = "wasm32")]
    #[test]
    fn arc_3_maybe_send_and_maybe_sync_are_empty_on_wasm32() {
        fn is_maybe_send_and_maybe_sync<T: MaybeSend + MaybeSync + ?Sized>() {}
        is_maybe_send_and_maybe_sync::<std::rc::Rc<u8>>();
    }

    #[cfg(target_arch = "wasm32")]
    #[test]
    fn arc_3_a_box_future_can_hold_a_value_that_is_not_send_on_wasm32() {
        let shared = std::rc::Rc::new(7_u8);
        let future: BoxFuture<'static, u8> = Box::pin(async move { *shared });
        drop(future);
    }
}
