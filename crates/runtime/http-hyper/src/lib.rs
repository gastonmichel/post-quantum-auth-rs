//! The outbound HTTPS client of pqauth (ADP-7).
//!
//! [`HyperClient`] implements the [`HttpClient`] port with hyper, hyper-util and
//! hyper-rustls. The application gives the TLS configuration. This crate selects
//! no TLS provider and no root certificates.
//!
//! The client obeys the contract of the port:
//!
//! - HTTPS only.
//! - The client does not follow redirects. A `3xx` response comes back as it is.
//! - A cap on the response size. The default is 1 MiB.
//! - A total timeout over the lookup, the connection, TLS, the request and the
//!   body. The default is 10 seconds.
//! - No requests to an address that is not public, if the URL came from
//!   outside the configuration ([`pqauth_rt::UrlSource::Outside`], the
//!   default). The client examines each address of the DNS lookup, and it
//!   connects only to an address that it examined. For a URL from the
//!   configuration ([`pqauth_rt::UrlSource::Configuration`]), the client does
//!   not do this check.
//!
//!   The check refuses each range of the IANA special-purpose address
//!   registries, also a range that is globally reachable, and each IPv6 address
//!   outside `2000::/3`. Limit: a NAT64 prefix that is specific to a network
//!   (RFC 6052) is not in a registry. The check cannot find it.
//!
//! The client makes the `Content-Length`, `Transfer-Encoding` and `Host`
//! headers. It refuses a request that gives `Content-Length` or
//! `Transfer-Encoding`. A request can give one `Host` header, for example for a
//! signature (ADP-18). Its value must be equal to the authority of the URL, byte
//! for byte. The client sends the host one time: in the `host` header for
//! HTTP/1.1, and in `:authority` for HTTP/2.
//!
//! The client speaks HTTP/1.1 and HTTP/2. It sets the ALPN list of the TLS
//! configuration to `h2` and `http/1.1`, and it speaks the protocol that the
//! server selects. It has no cookies, no proxies and no automatic decompression.
//!
//! A limit of the DNS lookup: the client uses the lookup of the operating
//! system through tokio. This lookup runs on a blocking thread, and it can
//! continue after the timeout. The total timeout always returns to the caller
//! in time. The client discards a result that comes after the timeout, and that
//! result cannot start a connection. But each late lookup holds one blocking
//! thread of tokio until the operating system answers.
//!
//! The client uses tokio for the connection and the timer. Call it only inside a
//! tokio runtime.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

mod address;
mod body;
mod engine;
mod resolve;
mod transport;

#[cfg(test)]
mod tests;

use std::time::Duration;

use pqauth_rt::{BoxFuture, HttpClient, HttpClientError, OutboundRequest, OutboundResponse};

use crate::engine::Engine;
use crate::resolve::SystemResolver;
use crate::transport::TlsTransport;

/// The outbound HTTPS client with hyper and rustls (ADP-7).
pub struct HyperClient {
    engine: Engine<SystemResolver, TlsTransport>,
}

impl HyperClient {
    /// Makes a client with the TLS configuration of the application.
    ///
    /// The configuration contains the TLS provider and the root certificates.
    /// The client replaces its ALPN list with `h2` and `http/1.1`.
    #[must_use]
    pub fn new(tls_config: rustls::ClientConfig) -> Self {
        Self {
            engine: Engine::new(SystemResolver, TlsTransport::new(tls_config)),
        }
    }

    /// Sets the total timeout of one request.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.engine.timeout = timeout;
        self
    }

    /// Sets the cap on the size of the response body, in bytes.
    #[must_use]
    pub fn with_max_response_size(mut self, bytes: usize) -> Self {
        self.engine.max_response_size = bytes;
        self
    }
}

impl core::fmt::Debug for HyperClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HyperClient")
            .field("timeout", &self.engine.timeout)
            .field("max_response_size", &self.engine.max_response_size)
            .finish_non_exhaustive()
    }
}

impl HttpClient for HyperClient {
    fn send(
        &self,
        req: OutboundRequest,
    ) -> BoxFuture<'_, Result<OutboundResponse, HttpClientError>> {
        Box::pin(self.engine.send(req))
    }
}
