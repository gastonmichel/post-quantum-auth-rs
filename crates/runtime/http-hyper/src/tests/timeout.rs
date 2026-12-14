//! ADP-7: a total timeout over the lookup, the connection, TLS, the request
//! and the body. The tests use the paused clock of tokio, not the real clock.

use std::time::Duration;

use pqauth_rt::{HttpClientError, OutboundRequest, OutboundResponse};
use tokio::io::AsyncWriteExt;
use tokio::time::Instant;

use super::support::{
    FixedResolver, MemoryTransport, SilentResolver, SilentTransport, engine, get, read_request,
    server,
};
use crate::engine::Engine;
use crate::resolve::Resolve;
use crate::transport::Transport;

const TIMEOUT: Duration = Duration::from_secs(5);

/// Sends one request with the timeout of these tests, and returns the result
/// and the time on the paused clock.
async fn timed<R: Resolve, T: Transport>(
    mut engine: Engine<R, T>,
    req: OutboundRequest,
) -> (Result<OutboundResponse, HttpClientError>, Duration) {
    engine.timeout = TIMEOUT;
    let start = Instant::now();
    // The guard turns a client with no timeout into a failure, not a hang.
    let result = tokio::time::timeout(Duration::from_secs(3600), engine.send(req))
        .await
        .expect("the client has no timeout");
    (result, start.elapsed())
}

#[tokio::test(start_paused = true)]
async fn adp_7_a_lookup_that_does_not_complete_gives_a_timeout() {
    let engine = Engine::new(SilentResolver, MemoryTransport::new(server(|_| async {})));
    let (result, elapsed) = timed(engine, get("https://idp.example/")).await;
    assert_eq!(result, Err(HttpClientError::Timeout));
    assert_eq!(elapsed, TIMEOUT);
}

#[tokio::test(start_paused = true)]
async fn adp_7_a_connection_or_tls_handshake_that_does_not_complete_gives_a_timeout() {
    let engine = Engine::new(FixedResolver::new(&["93.184.216.34"]), SilentTransport);
    let (result, elapsed) = timed(engine, get("https://idp.example/")).await;
    assert_eq!(result, Err(HttpClientError::Timeout));
    assert_eq!(elapsed, TIMEOUT);
}

#[tokio::test(start_paused = true)]
async fn adp_7_a_server_that_does_not_answer_gives_a_timeout() {
    let transport = MemoryTransport::new(server(|mut stream| async move {
        read_request(&mut stream).await;
        core::future::pending::<()>().await;
    }));
    let (result, elapsed) = timed(
        engine(&["93.184.216.34"], &transport),
        get("https://idp.example/"),
    )
    .await;
    assert_eq!(result, Err(HttpClientError::Timeout));
    assert_eq!(elapsed, TIMEOUT);
}

#[tokio::test(start_paused = true)]
async fn adp_7_a_slow_body_gives_a_timeout_for_the_total_time() {
    // Each byte comes one second after the last, and the body has 100 bytes.
    let transport = MemoryTransport::new(server(|mut stream| async move {
        read_request(&mut stream).await;
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\n")
            .await;
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_secs(1)).await;
            if stream.write_all(b"x").await.is_err() {
                return;
            }
        }
    }));
    let (result, elapsed) = timed(
        engine(&["93.184.216.34"], &transport),
        get("https://idp.example/"),
    )
    .await;
    assert_eq!(result, Err(HttpClientError::Timeout));
    assert_eq!(elapsed, TIMEOUT);
}

#[tokio::test(start_paused = true)]
async fn adp_7_the_default_timeout_is_ten_seconds() {
    let transport = MemoryTransport::new(server(|_| async {}));
    assert_eq!(
        engine(&["93.184.216.34"], &transport).timeout,
        Duration::from_secs(10)
    );
}
