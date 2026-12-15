//! The body types and the read of a request body with a hard limit (ADP-1, ADP-4).

use core::convert::Infallible;
use core::future::poll_fn;
use core::pin::Pin;
use core::task::{Context, Poll};

use bytes::{Buf, Bytes, BytesMut};
use http_body::{Body, Frame, SizeHint};

/// A body of a single buffered chunk (ADP-1).
///
/// The service gives each response with this body. An adapter that does not
/// use tower can also put a request body in it (ADP-4).
///
/// The body can contain a secret, for example a new API key, a session token or a password.
/// Thus the `Debug` form shows only its length (CRY-5).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Buffered(Option<Bytes>);

impl core::fmt::Debug for Buffered {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Buffered([REDACTED] ({} bytes))", self.bytes().len())
    }
}

impl Buffered {
    /// Makes an empty body.
    #[must_use]
    pub fn empty() -> Self {
        Self(None)
    }

    /// Gives the bytes of the body, without a read of a frame.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.0.as_deref().unwrap_or_default()
    }
}

impl From<Bytes> for Buffered {
    fn from(bytes: Bytes) -> Self {
        Self((!bytes.is_empty()).then_some(bytes))
    }
}

impl From<Vec<u8>> for Buffered {
    fn from(bytes: Vec<u8>) -> Self {
        Self::from(Bytes::from(bytes))
    }
}

impl From<&'static str> for Buffered {
    fn from(text: &'static str) -> Self {
        Self::from(Bytes::from_static(text.as_bytes()))
    }
}

impl Body for Buffered {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        Poll::Ready(self.0.take().map(|bytes| Ok(Frame::data(bytes))))
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.0.as_ref().map_or(0, |bytes| bytes.len() as u64))
    }
}

/// The body of each response of the service: a single buffered chunk (ADP-1).
pub type AuthBody = Buffered;

/// The reason why the service did not read a request body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadError {
    /// The body is larger than the limit.
    TooLarge,
    /// The body stream gave an error.
    Broken,
}

/// Reads all of `body`, and stops when it is larger than `limit` bytes (ADP-1).
///
/// The buffer cannot grow past the limit, also when no outer limit layer is installed.
pub(crate) async fn read<B: Body>(body: B, limit: usize) -> Result<Bytes, ReadError> {
    let limit_u64 = u64::try_from(limit).unwrap_or(u64::MAX);
    if body.size_hint().lower() > limit_u64 {
        return Err(ReadError::TooLarge);
    }
    let mut body = Box::pin(body);
    let mut buffer = BytesMut::new();
    loop {
        let frame = poll_fn(|cx| body.as_mut().poll_frame(cx)).await;
        let Some(frame) = frame else {
            return Ok(buffer.freeze());
        };
        let Ok(frame) = frame else {
            return Err(ReadError::Broken);
        };
        let Ok(mut data) = frame.into_data() else {
            // A trailer frame carries no data.
            continue;
        };
        if buffer.len().saturating_add(data.remaining()) > limit {
            return Err(ReadError::TooLarge);
        }
        while data.has_remaining() {
            let chunk = data.chunk();
            buffer.extend_from_slice(chunk);
            let read = chunk.len();
            data.advance(read);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqauth_testkit::now_or_never;

    /// CRY-5: a log line can contain a `Debug` form, and a body can contain a secret.
    #[test]
    fn cry_5_the_debug_form_of_a_body_shows_its_length_and_not_its_content() {
        let body = Buffered::from(r#"{"password":"correct horse"}"#);
        assert_eq!(format!("{body:?}"), "Buffered([REDACTED] (28 bytes))");
        let request = http::Request::new(body.clone());
        let response = http::Response::<AuthBody>::new(body);
        for text in [format!("{request:?}"), format!("{response:?}")] {
            assert!(!text.contains("password"), "{text}");
            assert!(!text.contains("correct horse"), "{text}");
        }
        let empty = Buffered::empty();
        assert_eq!(format!("{empty:?}"), "Buffered([REDACTED] (0 bytes))");
    }

    #[test]
    fn adp_1_the_service_reads_a_body_up_to_the_limit() {
        let body = Buffered::from("{\"a\":1}");
        assert_eq!(
            now_or_never(read(body, 7)).unwrap(),
            Ok(Bytes::from_static(b"{\"a\":1}"))
        );
    }

    #[test]
    fn adp_1_the_service_stops_at_a_body_that_is_larger_than_the_limit() {
        let body = Buffered::from("{\"a\":1}");
        assert_eq!(
            now_or_never(read(body, 6)).unwrap(),
            Err(ReadError::TooLarge)
        );
    }

    /// A body with no size hint, which gives one frame of `size` bytes after each poll.
    struct Endless(usize);

    impl Body for Endless {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
            Poll::Ready(Some(Ok(Frame::data(Bytes::from(vec![b'x'; self.0])))))
        }
    }

    #[test]
    fn adp_1_the_buffer_cannot_grow_past_the_limit_with_no_size_hint() {
        assert_eq!(
            now_or_never(read(Endless(10), 1_000)).unwrap(),
            Err(ReadError::TooLarge)
        );
    }
}
