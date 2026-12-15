//! ADP-7: a total timeout over the lookup, the connection, TLS, the request
//! and the body. The tests use the paused clock of tokio, not the real clock.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use pqauth_rt::{BoxFuture, HttpClientError, OutboundRequest, OutboundResponse};
use tokio::io::AsyncWriteExt;
use tokio::time::Instant;

use super::support::{
    FixedResolver, MemoryIo, MemoryTransport, SilentResolver, SilentTransport, canned, engine, get,
    read_request, server,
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

/// A transport whose connection to one address never completes. The other
/// addresses get the memory transport.
struct OneSilentAddress {
    silent: IpAddr,
    inner: MemoryTransport,
}

impl Transport for OneSilentAddress {
    type Io = MemoryIo;

    fn connect(&self, address: SocketAddr, uri: &http::Uri) -> BoxFuture<'_, io::Result<MemoryIo>> {
        if address.ip() == self.silent {
            Box::pin(core::future::pending())
        } else {
            self.inner.connect(address, uri)
        }
    }
}

#[tokio::test(start_paused = true)]
async fn adp_7_one_address_that_does_not_answer_does_not_use_all_the_time() {
    let inner = MemoryTransport::new(canned(b"HTTP/1.1 204 No Content\r\n\r\n", Arc::default()));
    let engine = Engine::new(
        FixedResolver::new(&["93.184.216.34", "93.184.216.35"]),
        OneSilentAddress {
            silent: "93.184.216.34".parse().unwrap(),
            inner: inner.clone(),
        },
    );
    let (result, elapsed) = timed(engine, get("https://idp.example/")).await;
    assert_eq!(result.map(|response| response.status), Ok(204));
    // The first address gets half of the time, and then the client tries the second.
    assert_eq!(elapsed, TIMEOUT / 2);
    assert_eq!(
        *inner.connects.lock().unwrap(),
        ["93.184.216.35:443".parse::<SocketAddr>().unwrap()]
    );
}

#[tokio::test(start_paused = true)]
async fn adp_7_each_address_gets_a_part_of_the_time_that_remains() {
    // Three silent addresses: 5 s / 3, then the rest / 2, then the rest.
    let engine = Engine::new(
        FixedResolver::new(&["93.184.216.34", "93.184.216.35", "93.184.216.36"]),
        SilentTransport,
    );
    let (result, elapsed) = timed(engine, get("https://idp.example/")).await;
    assert_eq!(result, Err(HttpClientError::Timeout));
    assert_eq!(elapsed, TIMEOUT);
}

#[tokio::test(start_paused = true)]
async fn adp_7_a_timeout_too_large_for_the_clock_does_not_panic() {
    let transport =
        MemoryTransport::new(canned(b"HTTP/1.1 204 No Content\r\n\r\n", Arc::default()));
    let mut engine = engine(&["93.184.216.34"], &transport);
    engine.timeout = Duration::MAX;
    let result = engine.send(get("https://idp.example/")).await;
    assert_eq!(result.map(|response| response.status), Ok(204));
}

/// A resolver like the system lookup: a separate task does the lookup and
/// continues when the request stops. It answers after `delay`.
struct LateResolver {
    delay: Duration,
    answered: Arc<AtomicBool>,
}

impl Resolve for LateResolver {
    fn resolve<'a>(&'a self, _host: &'a str, _port: u16) -> BoxFuture<'a, io::Result<Vec<IpAddr>>> {
        let (delay, answered) = (self.delay, Arc::clone(&self.answered));
        let lookup = tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            answered.store(true, Ordering::SeqCst);
            vec!["93.184.216.34".parse::<IpAddr>().unwrap()]
        });
        Box::pin(async move { lookup.await.map_err(io::Error::other) })
    }
}

#[tokio::test(start_paused = true)]
async fn adp_7_a_lookup_result_after_the_timeout_does_not_start_a_connection() {
    let answered = Arc::new(AtomicBool::new(false));
    let transport =
        MemoryTransport::new(canned(b"HTTP/1.1 204 No Content\r\n\r\n", Arc::default()));
    let resolver = LateResolver {
        delay: TIMEOUT * 2,
        answered: Arc::clone(&answered),
    };
    let (result, elapsed) = timed(
        Engine::new(resolver, transport.clone()),
        get("https://idp.example/"),
    )
    .await;
    assert_eq!(result, Err(HttpClientError::Timeout));
    assert_eq!(elapsed, TIMEOUT);
    // The lookup continues and gives its result after the timeout.
    tokio::time::sleep(TIMEOUT * 4).await;
    assert!(answered.load(Ordering::SeqCst));
    assert!(transport.connects.lock().unwrap().is_empty());
}
