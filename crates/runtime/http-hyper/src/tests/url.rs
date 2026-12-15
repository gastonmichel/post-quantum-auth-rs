//! ADP-7: the client validates the authority of the URL before the lookup.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use pqauth_rt::HttpClientError;

use super::support::{MemoryTransport, Server, canned, engine, get, no_server, server};

const OK: &[u8] = b"HTTP/1.1 204 No Content\r\n\r\n";

/// Sends `url` and asserts a refusal with no lookup and no connection.
async fn assert_refused_before_the_lookup(url: &str) {
    let transport = MemoryTransport::new(no_server());
    let engine = engine(&["93.184.216.34"], &transport);
    assert_eq!(
        engine.send(get(url)).await,
        Err(HttpClientError::Transport),
        "{url}"
    );
    assert!(
        engine.resolver().lookups.lock().unwrap().is_empty(),
        "{url}"
    );
    assert!(transport.connects.lock().unwrap().is_empty(), "{url}");
}

#[tokio::test]
async fn adp_7_a_url_with_a_port_that_is_not_valid_is_refused_before_the_lookup() {
    for url in [
        "https://idp.example:65536/token",
        "https://idp.example:99999999999/token",
        "https://idp.example:abc/token",
        "https://idp.example:44a/token",
        "https://idp.example:-1/token",
        "https://idp.example:+443/token",
        "https://idp.example:0/token",
        "https://idp.example:/token",
        "https://idp.example:",
        "https://[2606:4700:4700::1111]:65536/token",
        "https://[2606:4700:4700::1111]:abc/token",
        "https://[2606:4700:4700::1111]:/token",
        "https://[2606:4700:4700::1111]x/token",
    ] {
        assert_refused_before_the_lookup(url).await;
    }
}

#[tokio::test]
async fn adp_7_a_url_with_user_information_is_refused_before_the_lookup() {
    for url in [
        "https://user:secret@idp.example/token",
        "https://user@idp.example/token",
        "https://@idp.example/token",
        "https://user@[2606:4700:4700::1111]/token",
    ] {
        assert_refused_before_the_lookup(url).await;
    }
}

#[tokio::test]
async fn adp_7_a_url_with_a_valid_port_or_no_port_connects_to_that_port() {
    for (url, address) in [
        ("https://idp.example/token", "93.184.216.34:443"),
        ("https://idp.example:443/token", "93.184.216.34:443"),
        ("https://idp.example:1/token", "93.184.216.34:1"),
        ("https://idp.example:65535/token", "93.184.216.34:65535"),
        (
            "https://[2606:4700:4700::1111]/token",
            "[2606:4700:4700::1111]:443",
        ),
        (
            "https://[2606:4700:4700::1111]:8443/token",
            "[2606:4700:4700::1111]:8443",
        ),
    ] {
        let transport = MemoryTransport::new(canned(OK, Arc::default()));
        let result = engine(&["93.184.216.34"], &transport)
            .send(get(url))
            .await
            .map(|response| response.status);
        assert_eq!(result, Ok(204), "{url}");
        assert_eq!(
            *transport.connects.lock().unwrap(),
            [address.parse::<SocketAddr>().unwrap()],
            "{url}"
        );
    }
}

/// A hyper HTTP/2 server that answers with the path and the query that it got.
fn h2_target_server() -> Server {
    server(|stream| async move {
        let service = service_fn(|request: http::Request<hyper::body::Incoming>| async move {
            let target = request
                .uri()
                .path_and_query()
                .map_or(String::new(), ToString::to_string);
            Ok::<_, Infallible>(http::Response::new(target))
        });
        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(stream), service)
            .await;
    })
}

#[tokio::test]
async fn adp_7_a_url_with_a_query_and_no_path_sends_the_root_path_on_http_1_1() {
    for (url, line) in [
        ("https://idp.example?key=abc", "GET /?key=abc HTTP/1.1\r\n"),
        ("https://idp.example", "GET / HTTP/1.1\r\n"),
        (
            "https://idp.example:8443?key=abc",
            "GET /?key=abc HTTP/1.1\r\n",
        ),
    ] {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let transport = MemoryTransport::new(canned(OK, Arc::clone(&requests)));
        let result = engine(&["93.184.216.34"], &transport)
            .send(get(url))
            .await
            .map(|response| response.status);
        assert_eq!(result, Ok(204), "{url}");
        let request = requests.lock().unwrap()[0].clone();
        assert!(request.starts_with(line), "{url}: {request}");
    }
}

#[tokio::test]
async fn adp_7_a_url_with_a_query_and_no_path_sends_the_root_path_on_http_2() {
    for (url, target) in [
        ("https://idp.example?key=abc", "/?key=abc"),
        ("https://idp.example", "/"),
        ("https://idp.example/jwks?key=abc", "/jwks?key=abc"),
    ] {
        let transport = MemoryTransport::new(h2_target_server()).with_h2();
        let response = engine(&["93.184.216.34"], &transport)
            .send(get(url))
            .await
            .unwrap();
        assert_eq!(response.status, 200, "{url}");
        assert_eq!(response.body, target.as_bytes(), "{url}");
    }
}
