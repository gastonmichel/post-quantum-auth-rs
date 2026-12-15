//! ADP-7: errors do not contain secrets.

use std::sync::Arc;

use pqauth_rt::{HttpClient, OutboundMethod, OutboundRequest};

use super::fake_tls::client_config;
use super::support::{MemoryTransport, SilentTransport, canned, engine, server};
use crate::HyperClient;

const SECRET: &str = "s3cr3t-client-secret";

fn secret_request(url: &str) -> OutboundRequest {
    OutboundRequest {
        method: OutboundMethod::Post,
        url: url.to_owned(),
        headers: vec![("authorization".to_owned(), format!("Basic {SECRET}"))],
        body: format!("client_secret={SECRET}").into_bytes(),
        url_source: pqauth_rt::UrlSource::default(),
    }
}

#[tokio::test]
async fn adp_7_an_error_does_not_contain_the_headers_or_the_body_of_the_request() {
    let closed = MemoryTransport::new(server(|_stream| async {}));
    let large = MemoryTransport::new(canned(
        b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello",
        Arc::default(),
    ));
    let mut errors = Vec::new();
    errors.push(
        engine(&["93.184.216.34"], &closed)
            .send(secret_request("https://idp.example/token"))
            .await,
    );
    errors.push(
        engine(&["10.0.0.1"], &closed)
            .send(secret_request("https://idp.example/token"))
            .await,
    );
    errors.push(
        engine(&["93.184.216.34"], &closed)
            .send(secret_request("http://idp.example/token"))
            .await,
    );
    let mut capped = engine(&["93.184.216.34"], &large);
    capped.max_response_size = 1;
    errors.push(
        capped
            .send(secret_request("https://idp.example/token"))
            .await,
    );
    for result in errors {
        let error = result.unwrap_err();
        let text = format!("{error:?} {error}");
        assert!(!text.contains(SECRET), "{text}");
    }
}

#[test]
fn adp_7_the_debug_form_of_the_client_shows_only_its_limits() {
    let client = HyperClient::new(client_config(&[]));
    assert_eq!(
        format!("{client:?}"),
        "HyperClient { timeout: 10s, max_response_size: 1048576, .. }"
    );
}

/// A request with the secret in the URL query and in a header.
fn secret_query_request(url: &str) -> OutboundRequest {
    OutboundRequest {
        method: OutboundMethod::Get,
        url: format!("{url}?client_secret={SECRET}"),
        headers: vec![("x-api-key".to_owned(), SECRET.to_owned())],
        body: Vec::new(),
        url_source: pqauth_rt::UrlSource::default(),
    }
}

fn assert_no_secret(text: &str) {
    assert!(!text.contains(SECRET), "{text}");
}

#[tokio::test(start_paused = true)]
async fn adp_7_an_error_does_not_contain_a_secret_of_the_url_query_or_a_header() {
    let closed = MemoryTransport::new(server(|_stream| async {}));
    let large = MemoryTransport::new(canned(
        b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello",
        Arc::default(),
    ));
    let mut results = Vec::new();
    for url in [
        "https://idp.example/token",
        "http://idp.example/token",
        "https://idp.example:abc/token",
        "https://user@idp.example/token",
    ] {
        results.push(
            engine(&["93.184.216.34"], &closed)
                .send(secret_query_request(url))
                .await,
        );
    }
    results.push(
        engine(&["10.0.0.1"], &closed)
            .send(secret_query_request("https://idp.example/token"))
            .await,
    );
    let mut refused = secret_query_request("https://idp.example/token");
    refused
        .headers
        .push(("content-length".to_owned(), SECRET.to_owned()));
    results.push(engine(&["93.184.216.34"], &closed).send(refused).await);
    let mut capped = engine(&["93.184.216.34"], &large);
    capped.max_response_size = 1;
    results.push(
        capped
            .send(secret_query_request("https://idp.example/token"))
            .await,
    );
    let mut silent = crate::engine::Engine::new(
        super::support::FixedResolver::new(&["93.184.216.34"]),
        SilentTransport,
    );
    silent.timeout = std::time::Duration::from_secs(1);
    results.push(
        silent
            .send(secret_query_request("https://idp.example/token"))
            .await,
    );
    assert_eq!(results.len(), 8);
    for result in results {
        let error = result.unwrap_err();
        assert_no_secret(&format!("{error:?} {error}"));
    }
}

#[tokio::test]
async fn adp_7_the_debug_form_of_the_client_does_not_contain_a_secret_after_a_request() {
    let client = HyperClient::new(client_config(&[]));
    for url in ["https://127.0.0.1/token", "http://idp.example/token"] {
        let error = client.send(secret_query_request(url)).await.unwrap_err();
        assert_no_secret(&format!("{error:?} {error}"));
        assert_no_secret(&format!("{client:?}"));
    }
}
