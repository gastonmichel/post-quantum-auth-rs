//! ADP-7: one exchange, no redirects, no cookies, no proxies and no
//! automatic decompression.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use pqauth_rt::{OutboundMethod, OutboundRequest};

use super::support::{MemoryTransport, canned, engine, get};

const OK: &[u8] =
    b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n{}";

#[tokio::test]
async fn adp_7_the_client_returns_the_status_the_headers_and_the_body() {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let transport = MemoryTransport::new(canned(OK, Arc::clone(&requests)));
    let response = engine(&["93.184.216.34"], &transport)
        .send(get("https://idp.example/jwks?x=1"))
        .await
        .unwrap();
    assert_eq!(response.status, 200);
    assert!(
        response
            .headers
            .contains(&("content-type".to_owned(), "application/json".to_owned()))
    );
    assert_eq!(response.body, b"{}");
    let request = requests.lock().unwrap()[0].clone();
    assert!(
        request.starts_with("GET /jwks?x=1 HTTP/1.1\r\n"),
        "{request}"
    );
    assert!(
        request
            .to_ascii_lowercase()
            .contains("host: idp.example\r\n"),
        "{request}"
    );
}

#[tokio::test]
async fn adp_7_the_client_connects_to_the_looked_up_address_with_the_port_of_the_url() {
    let transport = MemoryTransport::new(canned(OK, Arc::default()));
    let engine = engine(&["93.184.216.34"], &transport);
    engine.send(get("https://idp.example/jwks")).await.unwrap();
    engine
        .send(get("https://idp.example:8443/jwks"))
        .await
        .unwrap();
    let expected: Vec<SocketAddr> = vec![
        "93.184.216.34:443".parse().unwrap(),
        "93.184.216.34:8443".parse().unwrap(),
    ];
    assert_eq!(*transport.connects.lock().unwrap(), expected);
    assert_eq!(
        *engine.resolver().lookups.lock().unwrap(),
        ["idp.example", "idp.example"]
    );
}

#[tokio::test]
async fn adp_7_the_client_does_not_follow_a_redirect() {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let transport = MemoryTransport::new(canned(
        b"HTTP/1.1 302 Found\r\nlocation: https://other.example/\r\ncontent-length: 0\r\n\r\n",
        Arc::clone(&requests),
    ));
    let response = engine(&["93.184.216.34"], &transport)
        .send(get("https://idp.example/authorize"))
        .await
        .unwrap();
    assert_eq!(response.status, 302);
    assert!(
        response
            .headers
            .contains(&("location".to_owned(), "https://other.example/".to_owned()))
    );
    assert_eq!(transport.connects.lock().unwrap().len(), 1);
    assert_eq!(requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn adp_7_the_client_keeps_no_cookie() {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let transport = MemoryTransport::new(canned(
        b"HTTP/1.1 200 OK\r\nset-cookie: sid=abc; Path=/\r\ncontent-length: 0\r\n\r\n",
        Arc::clone(&requests),
    ));
    let engine = engine(&["93.184.216.34"], &transport);
    engine.send(get("https://idp.example/a")).await.unwrap();
    engine.send(get("https://idp.example/b")).await.unwrap();
    let second = requests.lock().unwrap()[1].to_ascii_lowercase();
    assert!(!second.contains("cookie"), "{second}");
}

#[tokio::test]
async fn adp_7_the_client_does_not_decompress_the_body() {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let transport = MemoryTransport::new(canned(
        b"HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ncontent-length: 4\r\n\r\n\x1f\x8b\x08\x00",
        Arc::clone(&requests),
    ));
    let response = engine(&["93.184.216.34"], &transport)
        .send(get("https://idp.example/a"))
        .await
        .unwrap();
    assert_eq!(response.body, b"\x1f\x8b\x08\x00");
    assert!(
        response
            .headers
            .contains(&("content-encoding".to_owned(), "gzip".to_owned()))
    );
    let request = requests.lock().unwrap()[0].to_ascii_lowercase();
    assert!(!request.contains("accept-encoding"), "{request}");
}

#[tokio::test]
async fn adp_7_the_client_sends_the_method_the_headers_and_the_body_of_the_request() {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let transport = MemoryTransport::new(canned(OK, Arc::clone(&requests)));
    let request = OutboundRequest {
        method: OutboundMethod::Post,
        url: "https://idp.example/token".to_owned(),
        headers: vec![(
            "content-type".to_owned(),
            "application/x-www-form-urlencoded".to_owned(),
        )],
        body: b"grant_type=authorization_code".to_vec(),
        url_source: pqauth_rt::UrlSource::default(),
    };
    engine(&["93.184.216.34"], &transport)
        .send(request)
        .await
        .unwrap();
    let sent = requests.lock().unwrap()[0].to_ascii_lowercase();
    assert!(sent.starts_with("post /token http/1.1\r\n"), "{sent}");
    assert!(
        sent.contains("content-type: application/x-www-form-urlencoded\r\n"),
        "{sent}"
    );
    assert!(
        sent.ends_with("\r\n\r\ngrant_type=authorization_code"),
        "{sent}"
    );
}
