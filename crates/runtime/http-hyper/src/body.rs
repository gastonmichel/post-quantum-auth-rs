//! The request body and the reading of the response body.

use core::convert::Infallible;
use core::pin::Pin;
use core::task::{Context, Poll};

use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use hyper::body::Incoming;
use pqauth_rt::HttpClientError;

/// A request body that is in memory.
pub(crate) struct Full(Option<Bytes>);

impl Full {
    pub(crate) fn new(body: Vec<u8>) -> Self {
        Self((!body.is_empty()).then(|| Bytes::from(body)))
    }
}

impl Body for Full {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        Poll::Ready(self.get_mut().0.take().map(|data| Ok(Frame::data(data))))
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.0.as_ref().map_or(0, |data| data.len() as u64))
    }
}

/// Reads the response body.
pub(crate) async fn read(mut body: Incoming) -> Result<Vec<u8>, HttpClientError> {
    let mut data = Vec::new();
    while let Some(frame) = core::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        let frame = frame.map_err(|_| HttpClientError::Transport)?;
        if let Some(chunk) = frame.data_ref() {
            data.extend_from_slice(chunk);
        }
    }
    Ok(data)
}
