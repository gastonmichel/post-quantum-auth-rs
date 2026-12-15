//! The test transport, the fixed resolver and the test servers.
//!
//! The transport gives an in-memory stream with no TLS. Only the tests of
//! this crate can reach it. The public client always uses TLS.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::rt::TokioIo;
use pqauth_rt::{BoxFuture, OutboundMethod, OutboundRequest, UrlSource};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

use crate::engine::Engine;
use crate::resolve::Resolve;
use crate::transport::Transport;

/// A resolver that gives fixed addresses and records each host name.
#[derive(Clone, Default)]
pub(crate) struct FixedResolver {
    addresses: Vec<IpAddr>,
    pub(crate) lookups: Arc<Mutex<Vec<String>>>,
}

impl FixedResolver {
    pub(crate) fn new(addresses: &[&str]) -> Self {
        Self {
            addresses: addresses.iter().map(|text| text.parse().unwrap()).collect(),
            lookups: Arc::default(),
        }
    }
}

impl Resolve for FixedResolver {
    fn resolve<'a>(&'a self, host: &'a str, _port: u16) -> BoxFuture<'a, io::Result<Vec<IpAddr>>> {
        self.lookups.lock().unwrap().push(host.to_owned());
        let addresses = self.addresses.clone();
        Box::pin(async move { Ok(addresses) })
    }
}

/// The server side of one in-memory connection.
pub(crate) type Server = Arc<dyn Fn(DuplexStream) -> BoxFuture<'static, ()> + Send + Sync>;

/// A transport over `tokio::io::duplex`, with no TLS.
#[derive(Clone)]
pub(crate) struct MemoryTransport {
    server: Server,
    h2: bool,
    pub(crate) connects: Arc<Mutex<Vec<SocketAddr>>>,
}

impl MemoryTransport {
    pub(crate) fn new(server: Server) -> Self {
        Self {
            server,
            h2: false,
            connects: Arc::default(),
        }
    }

    /// The transport reports that ALPN selected `h2`.
    pub(crate) fn with_h2(mut self) -> Self {
        self.h2 = true;
        self
    }
}

/// The client side of an in-memory connection.
pub(crate) struct MemoryIo {
    io: TokioIo<DuplexStream>,
    h2: bool,
}

impl hyper::rt::Read for MemoryIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl hyper::rt::Write for MemoryIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

impl Connection for MemoryIo {
    fn connected(&self) -> Connected {
        if self.h2 {
            Connected::new().negotiated_h2()
        } else {
            Connected::new()
        }
    }
}

impl Transport for MemoryTransport {
    type Io = MemoryIo;

    fn connect(
        &self,
        address: SocketAddr,
        _uri: &http::Uri,
    ) -> BoxFuture<'_, io::Result<MemoryIo>> {
        self.connects.lock().unwrap().push(address);
        let (client, server) = tokio::io::duplex(16 * 1024);
        tokio::spawn((self.server)(server));
        let h2 = self.h2;
        Box::pin(async move {
            Ok(MemoryIo {
                io: TokioIo::new(client),
                h2,
            })
        })
    }
}

/// Makes a server from an async function of the stream.
pub(crate) fn server<F, Fut>(f: F) -> Server
where
    F: Fn(DuplexStream) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    Arc::new(move |stream| Box::pin(f(stream)))
}

/// Reads one request head and its body (by `content-length`), as text.
pub(crate) async fn read_request(stream: &mut DuplexStream) -> String {
    let mut data = Vec::new();
    let mut byte = [0_u8; 1];
    while !data.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).await.unwrap_or(0) == 0 {
            break;
        }
        data.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&data).to_ascii_lowercase();
    let length = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length: "))
        .map_or(0, |value| value.trim().parse::<usize>().unwrap());
    let mut body = vec![0_u8; length];
    stream.read_exact(&mut body).await.unwrap();
    data.extend_from_slice(&body);
    String::from_utf8_lossy(&data).into_owned()
}

/// A server that records each request and writes `response` as it is.
pub(crate) fn canned(response: &'static [u8], requests: Arc<Mutex<Vec<String>>>) -> Server {
    server(move |mut stream| {
        let requests = Arc::clone(&requests);
        async move {
            let request = read_request(&mut stream).await;
            requests.lock().unwrap().push(request);
            let _ = stream.write_all(response).await;
            let _ = stream.shutdown().await;
        }
    })
}

/// An engine with the fixed resolver and the memory transport.
pub(crate) fn engine(
    addresses: &[&str],
    transport: &MemoryTransport,
) -> Engine<FixedResolver, MemoryTransport> {
    Engine::new(FixedResolver::new(addresses), transport.clone())
}

pub(crate) fn get(url: &str) -> OutboundRequest {
    OutboundRequest {
        method: OutboundMethod::Get,
        url: url.to_owned(),
        headers: Vec::new(),
        body: Vec::new(),
        url_source: UrlSource::default(),
    }
}

/// A GET request to a URL from the configuration of the operator.
pub(crate) fn configured_get(url: &str) -> OutboundRequest {
    OutboundRequest {
        url_source: UrlSource::Configuration,
        ..get(url)
    }
}

/// A server that must not get a connection.
///
/// It panics in the call of the transport, not in the spawned task of the
/// server. Thus the panic fails the test.
pub(crate) fn no_server() -> Server {
    Arc::new(|_stream| panic!("the client must not connect"))
}

/// A resolver that never answers.
pub(crate) struct SilentResolver;

impl Resolve for SilentResolver {
    fn resolve<'a>(&'a self, _host: &'a str, _port: u16) -> BoxFuture<'a, io::Result<Vec<IpAddr>>> {
        Box::pin(core::future::pending())
    }
}

/// A transport whose connection (TCP and TLS) never completes.
pub(crate) struct SilentTransport;

impl Transport for SilentTransport {
    type Io = MemoryIo;

    fn connect(
        &self,
        _address: SocketAddr,
        _uri: &http::Uri,
    ) -> BoxFuture<'_, io::Result<MemoryIo>> {
        Box::pin(core::future::pending())
    }
}
