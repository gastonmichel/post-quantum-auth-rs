//! ADP-7: a cap on the response size.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pqauth_rt::{HttpClientError, OutboundResponse};
use tokio::io::AsyncWriteExt;

use super::support::{MemoryTransport, Server, canned, engine, get, read_request, server};

/// The cap of these tests.
const CAP: usize = 16;

/// Sends one request with the cap of these tests. The paused clock of the
/// test turns a client that does not stop into a failure.
async fn send(server: Server) -> Result<OutboundResponse, HttpClientError> {
    let transport = MemoryTransport::new(server);
    let mut engine = engine(&["93.184.216.34"], &transport);
    engine.max_response_size = CAP;
    tokio::time::timeout(
        Duration::from_secs(3600),
        engine.send(get("https://idp.example/jwks")),
    )
    .await
    .expect("the client did not stop")
}

#[tokio::test(start_paused = true)]
async fn adp_7_a_body_equal_to_the_cap_is_permitted() {
    let response = send(canned(
        b"HTTP/1.1 200 OK\r\ncontent-length: 16\r\n\r\n0123456789abcdef",
        Arc::default(),
    ))
    .await
    .unwrap();
    assert_eq!(response.body, b"0123456789abcdef");
}

#[tokio::test(start_paused = true)]
async fn adp_7_a_body_larger_than_the_cap_gives_an_error() {
    let result = send(canned(
        b"HTTP/1.1 200 OK\r\ncontent-length: 17\r\n\r\n0123456789abcdefg",
        Arc::default(),
    ))
    .await;
    assert_eq!(result, Err(HttpClientError::ResponseTooLarge));
}

#[tokio::test(start_paused = true)]
async fn adp_7_a_chunked_body_with_no_content_length_larger_than_the_cap_gives_an_error() {
    let result = send(canned(
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n8\r\n01234567\r\n8\r\n89abcdef\r\n1\r\ng\r\n0\r\n\r\n",
        Arc::default(),
    ))
    .await;
    assert_eq!(result, Err(HttpClientError::ResponseTooLarge));
}

#[tokio::test(start_paused = true)]
async fn adp_7_a_body_that_ends_with_the_connection_and_is_larger_than_the_cap_gives_an_error() {
    let result = send(canned(
        b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n0123456789abcdefghijklmnop",
        Arc::default(),
    ))
    .await;
    assert_eq!(result, Err(HttpClientError::ResponseTooLarge));
}

#[tokio::test(start_paused = true)]
async fn adp_7_a_false_small_content_length_does_not_pass_the_cap() {
    let response = send(canned(
        b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\n0123456789abcdefghijklmnopqrstuvwxyz",
        Arc::default(),
    ))
    .await
    .unwrap();
    assert_eq!(response.body, b"0123");
}

#[tokio::test(start_paused = true)]
async fn adp_7_a_declared_length_larger_than_the_cap_gives_an_error_before_the_body() {
    // The server declares a large body and then sends nothing.
    let result = send(server(|mut stream| async move {
        read_request(&mut stream).await;
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 1000000000\r\n\r\n")
            .await;
        core::future::pending::<()>().await;
    }))
    .await;
    assert_eq!(result, Err(HttpClientError::ResponseTooLarge));
}

#[tokio::test(start_paused = true)]
async fn adp_7_the_client_stops_reading_at_the_cap() {
    let written = Arc::new(AtomicUsize::new(0));
    let stopped = Arc::new(AtomicBool::new(false));
    let (count, done) = (Arc::clone(&written), Arc::clone(&stopped));
    // The server sends chunks until the client closes the connection. After
    // 4 MiB it waits, and the paused clock then shows a client that did not stop.
    let endless = server(move |mut stream| {
        let (count, done) = (Arc::clone(&count), Arc::clone(&done));
        async move {
            read_request(&mut stream).await;
            let mut data = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
            while stream.write_all(&data).await.is_ok() {
                if count.fetch_add(data.len(), Ordering::SeqCst) > 4 * 1024 * 1024 {
                    core::future::pending::<()>().await;
                }
                data = b"400\r\n".to_vec();
                data.extend_from_slice(&[b'x'; 0x400]);
                data.extend_from_slice(b"\r\n");
            }
            done.store(true, Ordering::SeqCst);
        }
    });
    assert_eq!(send(endless).await, Err(HttpClientError::ResponseTooLarge));
    tokio::time::timeout(Duration::from_secs(3600), async {
        while !stopped.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the client did not close the connection");
    assert!(written.load(Ordering::SeqCst) < 1024 * 1024);
}

#[tokio::test(start_paused = true)]
async fn adp_7_the_default_cap_is_one_mebibyte() {
    let transport = MemoryTransport::new(canned(b"", Arc::new(Mutex::new(Vec::new()))));
    let engine = engine(&["93.184.216.34"], &transport);
    assert_eq!(engine.max_response_size, 1024 * 1024);
}

#[tokio::test(start_paused = true)]
async fn adp_7_a_false_small_content_length_with_a_chunked_body_does_not_pass_the_cap() {
    // The chunked encoding has priority over the content-length. The declared
    // length is below the cap, but the body is larger than the cap.
    let result = send(canned(
        b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\ntransfer-encoding: chunked\r\n\r\n8\r\n01234567\r\n8\r\n89abcdef\r\n1\r\ng\r\n0\r\n\r\n",
        Arc::default(),
    ))
    .await;
    assert_eq!(result, Err(HttpClientError::ResponseTooLarge));
}
