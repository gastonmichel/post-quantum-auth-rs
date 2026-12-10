//! A helper that polls a future one time.

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};

/// Polls `future` one time. Gives its value if it is ready, and `None` if it is not.
///
/// The fakes of this crate complete their futures immediately. Thus a test can
/// call a port with no async runtime.
pub fn now_or_never<F: Future>(future: F) -> Option<F::Output> {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(value) => Some(value),
        Poll::Pending => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qa_11_now_or_never_gives_the_value_of_a_ready_future() {
        assert_eq!(now_or_never(async { 7 }), Some(7));
    }

    #[test]
    fn qa_11_now_or_never_gives_none_for_a_pending_future() {
        assert_eq!(now_or_never(core::future::pending::<u8>()), None);
    }
}
