//! The connection to one checked address. A test gives an in-memory stream
//! through the same trait.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::task::{Context, Poll};

use http::Uri;
use hyper_rustls::{DefaultServerNameResolver, HttpsConnector, MaybeHttpsStream};
use hyper_util::client::legacy::connect::Connection;
use hyper_util::rt::TokioIo;
use pqauth_rt::BoxFuture;
use tokio::net::TcpStream;
use tower_service::Service;

/// Opens a connection to one address.
pub(crate) trait Transport: Send + Sync {
    /// The stream of the connection.
    type Io: hyper::rt::Read + hyper::rt::Write + Connection + Send + Unpin + 'static;

    /// Connects to `address`. `uri` gives the server name for TLS.
    fn connect(&self, address: SocketAddr, uri: &Uri) -> BoxFuture<'_, io::Result<Self::Io>>;
}

/// TCP and TLS with the configuration of the application.
pub(crate) struct TlsTransport {
    pub(crate) tls: Arc<rustls::ClientConfig>,
}

impl TlsTransport {
    /// Sets the ALPN list to `h2` and `http/1.1` (ADP-7).
    pub(crate) fn new(mut tls: rustls::ClientConfig) -> Self {
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Self { tls: Arc::new(tls) }
    }
}

/// A connector that connects only to one address. It does no lookup.
struct FixedAddress(SocketAddr);

impl Service<Uri> for FixedAddress {
    type Response = TokioIo<TcpStream>;
    type Error = io::Error;
    type Future = BoxFuture<'static, io::Result<TokioIo<TcpStream>>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _uri: Uri) -> Self::Future {
        let address = self.0;
        Box::pin(async move { Ok(TokioIo::new(TcpStream::connect(address).await?)) })
    }
}

impl Transport for TlsTransport {
    type Io = MaybeHttpsStream<TokioIo<TcpStream>>;

    fn connect(&self, address: SocketAddr, uri: &Uri) -> BoxFuture<'_, io::Result<Self::Io>> {
        let mut connector = HttpsConnector::new(
            FixedAddress(address),
            Arc::clone(&self.tls),
            true,
            Arc::new(DefaultServerNameResolver::default()),
        );
        let uri = uri.clone();
        Box::pin(async move { connector.call(uri).await.map_err(io::Error::other) })
    }
}
