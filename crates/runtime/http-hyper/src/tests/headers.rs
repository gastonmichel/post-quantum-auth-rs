//! ADP-7: the client makes the `Content-Length`, `Transfer-Encoding` and
//! `Host` headers. A request can give one `Host` header that is equal to the
//! authority of the URL (ADP-18).

use std::convert::Infallible;
use std::sync::{Arc, Mutex};

use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use pqauth_rt::{HttpClientError, OutboundRequest};

use super::support::{MemoryTransport, Server, canned, engine, get, no_server, server};

const OK: &[u8] = b"HTTP/1.1 204 No Content\r\n\r\n";

fn with_headers(url: &str, headers: &[(&str, &str)]) -> OutboundRequest {
    OutboundRequest {
        headers: headers
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect(),
        ..get(url)
    }
}

/// Sends `req` and asserts a refusal with no lookup and no connection.
async fn assert_refused_before_the_lookup(req: OutboundRequest) {
    let text = format!("{:?}", req.headers);
    let transport = MemoryTransport::new(no_server());
    let engine = engine(&["93.184.216.34"], &transport);
    assert_eq!(
        engine.send(req).await,
        Err(HttpClientError::Transport),
        "{text}"
    );
    assert!(
        engine.resolver().lookups.lock().unwrap().is_empty(),
        "{text}"
    );
    assert!(transport.connects.lock().unwrap().is_empty(), "{text}");
}

#[tokio::test]
async fn adp_7_a_request_with_content_length_or_transfer_encoding_is_refused_before_the_lookup() {
    for header in [
        ("Content-Length", "0"),
        ("content-length", "5"),
        ("CONTENT-LENGTH", "5"),
        ("Transfer-Encoding", "chunked"),
        ("transfer-encoding", "chunked"),
        ("tRaNsFeR-eNcOdInG", "gzip, chunked"),
    ] {
        assert_refused_before_the_lookup(with_headers("https://idp.example/token", &[header]))
            .await;
    }
}

#[tokio::test]
async fn adp_7_a_host_header_that_is_not_equal_to_the_authority_is_refused_before_the_lookup() {
    for (url, hosts) in [
        ("https://idp.example/token", &["other.example"][..]),
        ("https://idp.example/token", &["IDP.example"][..]),
        ("https://idp.example/token", &["idp.example:443"][..]),
        ("https://idp.example/token", &["idp.example:8443"][..]),
        ("https://idp.example/token", &[" idp.example"][..]),
        ("https://idp.example/token", &["idp.example "][..]),
        ("https://idp.example/token", &[""][..]),
        ("https://idp.example:443/token", &["idp.example"][..]),
        ("https://idp.example:8443/token", &["idp.example"][..]),
        (
            "https://idp.example/token",
            &["idp.example", "idp.example"][..],
        ),
        (
            "https://idp.example/token",
            &["idp.example", "other.example"][..],
        ),
    ] {
        let headers: Vec<(&str, &str)> = hosts.iter().map(|host| ("Host", *host)).collect();
        assert_refused_before_the_lookup(with_headers(url, &headers)).await;
    }
}

#[tokio::test]
async fn adp_7_a_second_host_header_with_a_different_case_is_refused() {
    assert_refused_before_the_lookup(with_headers(
        "https://idp.example/token",
        &[("Host", "idp.example"), ("host", "idp.example")],
    ))
    .await;
}

#[tokio::test]
async fn adp_7_a_host_header_equal_to_the_authority_is_sent_one_time_on_http_1_1() {
    for (url, name, host) in [
        ("https://idp.example/token", "Host", "idp.example"),
        ("https://idp.example/token", "hOsT", "idp.example"),
        ("https://idp.example:8443/token", "host", "idp.example:8443"),
        ("https://idp.example:443/token", "host", "idp.example:443"),
        (
            "https://[2606:4700:4700::1111]/token",
            "host",
            "[2606:4700:4700::1111]",
        ),
    ] {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let transport = MemoryTransport::new(canned(OK, Arc::clone(&requests)));
        let result = engine(&["93.184.216.34"], &transport)
            .send(with_headers(url, &[(name, host)]))
            .await
            .map(|response| response.status);
        assert_eq!(result, Ok(204), "{url}");
        let request = requests.lock().unwrap()[0].clone();
        let lines: Vec<&str> = request
            .lines()
            .filter(|line| line.to_ascii_lowercase().starts_with("host:"))
            .collect();
        assert_eq!(lines.len(), 1, "{request}");
        assert_eq!(
            lines[0].split_once(':').unwrap().1.trim(),
            host,
            "{request}"
        );
    }
}

/// A hyper HTTP/2 server that answers with the count of `host` headers and
/// the `:authority` of the request.
fn h2_host_server() -> Server {
    server(|stream| async move {
        let service = service_fn(|request: http::Request<hyper::body::Incoming>| async move {
            let hosts = request.headers().get_all(http::header::HOST).iter().count();
            let authority = request
                .uri()
                .authority()
                .map_or(String::new(), ToString::to_string);
            Ok::<_, Infallible>(http::Response::new(format!("{hosts} {authority}")))
        });
        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(stream), service)
            .await;
    })
}

#[tokio::test]
async fn adp_7_a_host_header_equal_to_the_authority_gives_only_the_authority_on_http_2() {
    for (url, host) in [
        ("https://idp.example/token", None),
        ("https://idp.example/token", Some("idp.example")),
        ("https://idp.example:8443/token", Some("idp.example:8443")),
    ] {
        let transport = MemoryTransport::new(h2_host_server()).with_h2();
        let headers: Vec<(&str, &str)> = host.iter().map(|host| ("Host", *host)).collect();
        let response = engine(&["93.184.216.34"], &transport)
            .send(with_headers(url, &headers))
            .await
            .unwrap();
        assert_eq!(response.status, 200, "{url}");
        let authority = url
            .trim_start_matches("https://")
            .split('/')
            .next()
            .unwrap();
        assert_eq!(
            String::from_utf8(response.body).unwrap(),
            format!("0 {authority}"),
            "{url}"
        );
    }
}
