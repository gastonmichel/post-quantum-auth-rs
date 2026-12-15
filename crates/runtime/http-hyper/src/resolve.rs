//! The DNS lookup. A test gives fixed addresses through the same trait.

use std::io;
use std::net::IpAddr;

use pqauth_rt::BoxFuture;

/// Finds the addresses of a host name.
pub(crate) trait Resolve: Send + Sync {
    /// Returns each address of `host`.
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> BoxFuture<'a, io::Result<Vec<IpAddr>>>;
}

/// The lookup of the operating system, through tokio.
///
/// The lookup runs on a blocking thread. It can continue after the timeout of
/// the request, and the client then discards its result (ADP-7).
pub(crate) struct SystemResolver;

impl Resolve for SystemResolver {
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> BoxFuture<'a, io::Result<Vec<IpAddr>>> {
        Box::pin(async move {
            Ok(tokio::net::lookup_host((host, port))
                .await?
                .map(|address| address.ip())
                .collect())
        })
    }
}
