//! ADP-7: the client sets the ALPN list and speaks the protocol that the
//! server selects.

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body::{Body, Frame};

use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use pqauth_rt::HttpClientError;

use super::fake_tls::client_config;
use super::support::{MemoryTransport, Server, engine, get, server};
use crate::HyperClient;

/// A hyper server that answers with the HTTP version of the request.
fn version_server(h2: bool) -> Server {
    server(move |stream| async move {
        let service = service_fn(|request: http::Request<hyper::body::Incoming>| async move {
            Ok::<_, Infallible>(http::Response::new(format!("{:?}", request.version())))
        });
        let io = TokioIo::new(stream);
        if h2 {
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(io, service)
                .await;
        } else {
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(io, service)
                .await;
        }
    })
}

#[test]
fn adp_7_the_client_sets_h2_and_http_1_1_on_the_tls_configuration() {
    let client = HyperClient::new(client_config(&[b"spdy/3", b"http/1.0"]));
    assert_eq!(
        client.engine.transport().tls.alpn_protocols,
        [b"h2".to_vec(), b"http/1.1".to_vec()]
    );
}

#[tokio::test]
async fn adp_7_the_client_speaks_http_2_when_the_server_selects_h2() {
    let transport = MemoryTransport::new(version_server(true)).with_h2();
    let response = engine(&["93.184.216.34"], &transport)
        .send(get("https://idp.example/jwks"))
        .await
        .unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"HTTP/2.0");
}

#[tokio::test]
async fn adp_7_the_client_speaks_http_1_1_when_the_server_does_not_select_h2() {
    let transport = MemoryTransport::new(version_server(false));
    let response = engine(&["93.184.216.34"], &transport)
        .send(get("https://idp.example/jwks"))
        .await
        .unwrap();
    assert_eq!(response.body, b"HTTP/1.1");
}

#[tokio::test]
async fn adp_7_the_cap_on_the_response_size_applies_to_http_2() {
    let transport = MemoryTransport::new(version_server(true)).with_h2();
    let mut engine = engine(&["93.184.216.34"], &transport);
    engine.max_response_size = 4;
    let result = engine.send(get("https://idp.example/jwks")).await;
    assert_eq!(result, Err(HttpClientError::ResponseTooLarge));
}

/// A response body of `frames` DATA frames of 4 bytes each, with no known length.
struct Frames {
    frames: usize,
    sent: Arc<AtomicUsize>,
}

impl Body for Frames {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let this = self.get_mut();
        if this.sent.load(Ordering::SeqCst) == this.frames {
            return Poll::Ready(None);
        }
        this.sent.fetch_add(1, Ordering::SeqCst);
        Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"abcd")))))
    }
}

/// A hyper HTTP/2 server that answers with `frames` DATA frames.
fn frames_server(frames: usize, sent: Arc<AtomicUsize>) -> Server {
    server(move |stream| {
        let sent = Arc::clone(&sent);
        async move {
            let service = service_fn(move |_request: http::Request<hyper::body::Incoming>| {
                let sent = Arc::clone(&sent);
                async move { Ok::<_, Infallible>(http::Response::new(Frames { frames, sent })) }
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(stream), service)
                .await;
        }
    })
}

#[tokio::test]
async fn adp_7_the_cap_applies_across_several_http_2_data_frames_with_no_known_length() {
    // Three frames of 4 bytes give 12 bytes. Each frame is below the cap of 10,
    // but the sum is above it.
    let sent = Arc::new(AtomicUsize::new(0));
    let transport = MemoryTransport::new(frames_server(3, Arc::clone(&sent))).with_h2();
    let mut engine = engine(&["93.184.216.34"], &transport);
    engine.max_response_size = 10;
    let result = engine.send(get("https://idp.example/jwks")).await;
    assert_eq!(result, Err(HttpClientError::ResponseTooLarge));
    assert!(sent.load(Ordering::SeqCst) >= 3);
}

#[tokio::test]
async fn adp_7_several_http_2_data_frames_up_to_the_cap_are_permitted() {
    let sent = Arc::new(AtomicUsize::new(0));
    let transport = MemoryTransport::new(frames_server(3, sent)).with_h2();
    let mut engine = engine(&["93.184.216.34"], &transport);
    engine.max_response_size = 12;
    let response = engine.send(get("https://idp.example/jwks")).await.unwrap();
    assert_eq!(response.body, b"abcdabcdabcd");
}
