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

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(target_arch = "wasm32"))]
    fn is_send<T: Send + ?Sized>() {}

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn arc_3_a_box_future_is_send_on_native_targets() {
        is_send::<BoxFuture<'static, ()>>();
    }

    #[cfg(target_arch = "wasm32")]
    #[test]
    fn arc_3_a_box_future_can_hold_a_value_that_is_not_send_on_wasm32() {
        let shared = std::rc::Rc::new(7_u8);
        let future: BoxFuture<'static, u8> = Box::pin(async move { *shared });
        drop(future);
    }
}
