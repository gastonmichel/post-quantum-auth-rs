//! ADP-7: HTTPS only.

use pqauth_rt::{HttpClient, HttpClientError};

use super::fake_tls::client_config;
use super::support::{MemoryTransport, configured_get, engine, get, no_server};
use crate::HyperClient;

#[tokio::test]
async fn adp_7_an_http_url_is_refused_before_any_lookup_or_connection() {
    let transport = MemoryTransport::new(no_server());
    let engine = engine(&["93.184.216.34"], &transport);
    let result = engine.send(get("http://idp.example/token")).await;
    assert_eq!(result, Err(HttpClientError::NotHttps));
    assert!(transport.connects.lock().unwrap().is_empty());
    assert!(engine.resolver().lookups.lock().unwrap().is_empty());
}

#[tokio::test]
async fn adp_7_the_hyper_client_refuses_an_http_url() {
    let client = HyperClient::new(client_config(&[]));
    let result = client.send(get("http://idp.example/token")).await;
    assert_eq!(result, Err(HttpClientError::NotHttps));
}

#[tokio::test]
async fn adp_7_a_url_with_no_scheme_or_a_different_scheme_is_refused() {
    let transport = MemoryTransport::new(no_server());
    let engine = engine(&["93.184.216.34"], &transport);
    for url in ["/token", "ftp://idp.example/token", "wss://idp.example/"] {
        assert_eq!(
            engine.send(get(url)).await,
            Err(HttpClientError::NotHttps),
            "{url}"
        );
    }
    assert!(transport.connects.lock().unwrap().is_empty());
}

#[tokio::test]
async fn adp_7_a_url_from_the_configuration_must_also_use_https() {
    let transport = MemoryTransport::new(no_server());
    let engine = engine(&["10.0.0.1"], &transport);
    for url in ["http://kms.internal.example/sign", "ftp://10.0.0.1/"] {
        assert_eq!(
            engine.send(configured_get(url)).await,
            Err(HttpClientError::NotHttps),
            "{url}"
        );
    }
    assert!(transport.connects.lock().unwrap().is_empty());
    assert!(engine.resolver().lookups.lock().unwrap().is_empty());
}

#[tokio::test]
#[should_panic(expected = "the client must not connect")]
async fn adp_7_a_connection_to_the_server_that_must_not_get_one_fails_the_test() {
    // This test checks the test support: a connection to `no_server` must fail
    // the test that made it.
    let transport = MemoryTransport::new(no_server());
    let _ = engine(&["93.184.216.34"], &transport)
        .send(get("https://idp.example/token"))
        .await;
}
