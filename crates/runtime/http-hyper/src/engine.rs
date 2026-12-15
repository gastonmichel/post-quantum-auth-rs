//! The request logic, over any resolver and any transport.

use core::future::{Future, poll_fn};
use core::pin::pin;
use core::task::Poll;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use http::header::{CONTENT_LENGTH, HOST, TRANSFER_ENCODING};
use http::uri::Scheme;
use http::{Method, Uri, Version};
use hyper::body::Incoming;
use hyper_util::client::legacy::connect::Connection;
use hyper_util::rt::TokioExecutor;
use pqauth_rt::{HttpClientError, OutboundMethod, OutboundRequest, OutboundResponse, UrlSource};
use tokio::time::Instant;

use crate::address;
use crate::body::{self, Full};

use crate::resolve::Resolve;
use crate::transport::Transport;

/// The default total timeout of one request.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// The default cap on the size of the response body: 1 MiB.
const DEFAULT_MAX_RESPONSE_SIZE: usize = 1024 * 1024;

/// The client logic. `HyperClient` uses the system resolver and TLS.
pub(crate) struct Engine<R, T> {
    resolver: R,
    transport: T,
    pub(crate) timeout: Duration,
    pub(crate) max_response_size: usize,
}

impl<R: Resolve, T: Transport> Engine<R, T> {
    pub(crate) fn new(resolver: R, transport: T) -> Self {
        Self {
            resolver,
            transport,
            timeout: DEFAULT_TIMEOUT,
            max_response_size: DEFAULT_MAX_RESPONSE_SIZE,
        }
    }

    #[cfg(test)]
    pub(crate) fn resolver(&self) -> &R {
        &self.resolver
    }

    #[cfg(test)]
    pub(crate) fn transport(&self) -> &T {
        &self.transport
    }

    /// Sends one request.
    pub(crate) async fn send(
        &self,
        req: OutboundRequest,
    ) -> Result<OutboundResponse, HttpClientError> {
        let uri = https_uri(&req.url)?;
        validate_authority(&uri)?;
        validate_headers(&uri, &req.headers)?;
        // One timeout over the lookup, the connection, TLS, the request and the body.
        // A timeout too large for the clock gives a deadline of about 30 years.
        let now = Instant::now();
        let deadline = now
            .checked_add(self.timeout)
            .unwrap_or_else(|| now + Duration::from_hours(30 * 365 * 24));
        tokio::time::timeout_at(deadline, self.exchange(uri, req, deadline))
            .await
            .unwrap_or(Err(HttpClientError::Timeout))
    }

    /// Looks up the host, connects and does one HTTP exchange.
    async fn exchange(
        &self,
        uri: Uri,
        req: OutboundRequest,
        deadline: Instant,
    ) -> Result<OutboundResponse, HttpClientError> {
        let host = uri.host().ok_or(HttpClientError::Transport)?;
        let port = uri.port_u16().unwrap_or(443);
        let addresses = self.addresses(host, port).await?;
        // For a URL from outside the configuration, each address must be public.
        // One address that is not public refuses the host.
        let checked = req.url_source != UrlSource::Configuration;
        if checked && !addresses.iter().all(|address| address::is_public(*address)) {
            return Err(HttpClientError::ForbiddenAddress);
        }
        let io = self.connect(&addresses, port, &uri, deadline).await?;
        // The protocol that the server selected with ALPN.
        let h2 = io.connected().is_negotiated_h2();
        let request = request(&uri, req, h2)?;
        let cap = self.max_response_size;
        if h2 {
            let (mut sender, connection) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
                    .await
                    .map_err(|_| HttpClientError::Transport)?;
            drive(connection, response(sender.send_request(request), cap)).await
        } else {
            let (mut sender, connection) = hyper::client::conn::http1::handshake(io)
                .await
                .map_err(|_| HttpClientError::Transport)?;
            drive(connection, response(sender.send_request(request), cap)).await
        }
    }

    /// Returns the addresses of `host`. An IP literal needs no lookup.
    async fn addresses(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, HttpClientError> {
        let literal = host
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'));
        if let Ok(address) = literal.unwrap_or(host).parse::<IpAddr>() {
            return Ok(vec![address]);
        }
        let addresses = self
            .resolver
            .resolve(host, port)
            .await
            .map_err(|_| HttpClientError::Transport)?;
        if addresses.is_empty() {
            return Err(HttpClientError::Transport);
        }
        Ok(addresses)
    }

    /// Connects to the first address that accepts the connection.
    ///
    /// Each address gets a part of the time that remains before `deadline`:
    /// the remaining time divided by the count of addresses that remain. The
    /// client tries the addresses one after the other, not in parallel.
    async fn connect(
        &self,
        addresses: &[IpAddr],
        port: u16,
        uri: &Uri,
        deadline: Instant,
    ) -> Result<T::Io, HttpClientError> {
        let mut error = HttpClientError::Transport;
        for (index, address) in addresses.iter().enumerate() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let count = u32::try_from(addresses.len() - index).unwrap_or(u32::MAX);
            let connection = self.transport.connect(SocketAddr::new(*address, port), uri);
            match tokio::time::timeout(remaining / count, connection).await {
                Ok(Ok(io)) => return Ok(io),
                Ok(Err(_)) => {}
                Err(_) => error = HttpClientError::Timeout,
            }
        }
        Err(error)
    }
}

/// Waits for the response, and reads its body up to `cap` bytes.
async fn response(
    sent: impl Future<Output = Result<http::Response<Incoming>, hyper::Error>>,
    cap: usize,
) -> Result<OutboundResponse, HttpClientError> {
    let response = sent.await.map_err(|_| HttpClientError::Transport)?;
    let status = response.status().as_u16();
    let headers = response
        .headers()
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_owned(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            )
        })
        .collect();
    let body = body::read(response.into_body(), cap).await?;
    Ok(OutboundResponse {
        status,
        headers,
        body,
    })
}

/// Builds the request. HTTP/1.1 uses the origin form and the `host` header.
/// HTTP/2 uses the absolute form, with no user information.
fn request(
    uri: &Uri,
    req: OutboundRequest,
    h2: bool,
) -> Result<http::Request<Full>, HttpClientError> {
    let method = match req.method {
        OutboundMethod::Get => Method::GET,
        OutboundMethod::Post => Method::POST,
        _ => return Err(HttpClientError::Transport),
    };
    let host = uri.host().ok_or(HttpClientError::Transport)?;
    let host = match uri.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    // The path, with `/` for an empty path, and then the query.
    let path = match uri.path() {
        "" => "/",
        path => path,
    };
    let target = match uri.query() {
        Some(query) => format!("{path}?{query}"),
        None => path.to_owned(),
    };
    let mut builder = http::Request::builder().method(method);
    builder = if h2 {
        builder
            .version(Version::HTTP_2)
            .uri(format!("https://{host}{target}"))
    } else {
        builder.uri(target.as_str()).header(HOST, host)
    };
    // The client makes the `host` header (or `:authority` for HTTP/2) from the
    // URL. A `host` header of the request is equal to it (`validate_headers`).
    for (name, value) in &req.headers {
        if !name.eq_ignore_ascii_case(HOST.as_str()) {
            builder = builder.header(name.as_str(), value.as_str());
        }
    }
    builder
        .body(Full::new(req.body))
        .map_err(|_| HttpClientError::Transport)
}

/// Polls the connection and `work` together, until `work` completes.
async fn drive<C, W, O>(connection: C, work: W) -> Result<O, HttpClientError>
where
    C: Future<Output = Result<(), hyper::Error>>,
    W: Future<Output = Result<O, HttpClientError>>,
{
    let mut connection = pin!(connection);
    let mut work = pin!(work);
    let mut connection_done = false;
    poll_fn(|cx| {
        loop {
            if let Poll::Ready(result) = work.as_mut().poll(cx) {
                return Poll::Ready(result);
            }
            if connection_done {
                return Poll::Ready(Err(HttpClientError::Transport));
            }
            match connection.as_mut().poll(cx) {
                // The work can complete now. Poll it one more time.
                Poll::Ready(_) => connection_done = true,
                Poll::Pending => return Poll::Pending,
            }
        }
    })
    .await
}

/// Parses `url`, and refuses each scheme other than `https` (ADP-7).
fn https_uri(url: &str) -> Result<Uri, HttpClientError> {
    let uri: Uri = url.parse().map_err(|_| HttpClientError::Transport)?;
    if uri.scheme() != Some(&Scheme::HTTPS) {
        return Err(HttpClientError::NotHttps);
    }
    Ok(uri)
}

/// Refuses an authority with user information or with a port that is not
/// valid (ADP-7). An absent port is valid, and the client then uses 443.
fn validate_authority(uri: &Uri) -> Result<(), HttpClientError> {
    let authority = uri.authority().ok_or(HttpClientError::Transport)?.as_str();
    if authority.contains('@') {
        return Err(HttpClientError::Transport);
    }
    // The port is the text after the colon that follows the host.
    let port = match authority.strip_prefix('[') {
        Some(rest) => {
            let (_, after_host) = rest.split_once(']').ok_or(HttpClientError::Transport)?;
            if after_host.is_empty() {
                None
            } else {
                Some(
                    after_host
                        .strip_prefix(':')
                        .ok_or(HttpClientError::Transport)?,
                )
            }
        }
        None => authority.split_once(':').map(|(_, port)| port),
    };
    let Some(port) = port else {
        return Ok(());
    };
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(HttpClientError::Transport);
    }
    match port.parse::<u16>() {
        Ok(0) | Err(_) => Err(HttpClientError::Transport),
        Ok(_) => Ok(()),
    }
}

/// Refuses a `Content-Length` or `Transfer-Encoding` header, and a `Host`
/// header that is not the only one or not equal to the authority (ADP-7).
///
/// The comparison is exact. It does not ignore case or spaces, and it does not
/// add or remove the port 443. A signed request (ADP-18) gives the authority of
/// its URL as it is, thus it passes.
fn validate_headers(uri: &Uri, headers: &[(String, String)]) -> Result<(), HttpClientError> {
    let authority = uri.authority().ok_or(HttpClientError::Transport)?.as_str();
    let mut hosts = 0_usize;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case(CONTENT_LENGTH.as_str())
            || name.eq_ignore_ascii_case(TRANSFER_ENCODING.as_str())
        {
            return Err(HttpClientError::Transport);
        }
        if name.eq_ignore_ascii_case(HOST.as_str()) {
            hosts += 1;
            if hosts > 1 || value != authority {
                return Err(HttpClientError::Transport);
            }
        }
    }
    Ok(())
}
