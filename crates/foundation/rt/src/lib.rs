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
