//! The client address: the socket peer address, or a forwarding header of a trusted proxy (ADP-8, ARC-7).

use core::net::IpAddr;

use http::HeaderName;
use http::request::Parts;

use crate::config::HttpConfigError;

/// The socket peer address of a request. The adapter puts it in the request extensions (ADP-8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerAddress(pub IpAddr);

/// The source of the client address (ADP-8, ARC-7).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum ClientAddressSource {
    /// The socket peer address in [`PeerAddress`]. Use this source when no proxy is in front of the server.
    Socket,
    /// The forwarding header of the trusted proxies.
    Proxies(TrustedProxies),
}

/// The networks of the trusted proxies and the header that they write (ADP-8).
#[derive(Debug, Clone)]
pub struct TrustedProxies {
    networks: Vec<Network>,
    header: HeaderName,
}

impl TrustedProxies {
    /// Makes the list from network texts such as `"10.0.0.0/8"` or `"192.0.2.7"`, with the header `X-Forwarded-For`.
    ///
    /// # Errors
    ///
    /// Returns [`HttpConfigError::MalformedProxyNetwork`] for an entry with an
    /// incorrect format, or with bits set after the prefix.
    pub fn new<'a>(networks: impl IntoIterator<Item = &'a str>) -> Result<Self, HttpConfigError> {
        let networks = networks
            .into_iter()
            .map(|text| {
                Network::parse(text)
                    .ok_or_else(|| HttpConfigError::MalformedProxyNetwork(text.to_owned()))
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            networks,
            header: HeaderName::from_static("x-forwarded-for"),
        })
    }

    /// Sets the header that the proxies write. The value is a list of addresses with a comma between them.
    #[must_use]
    pub fn header(mut self, header: HeaderName) -> Self {
        self.header = header;
        self
    }

    fn trusts(&self, address: IpAddr) -> bool {
        self.networks
            .iter()
            .any(|network| network.contains(address))
    }
}

/// An IP network: an address and the length of its prefix.
#[derive(Debug, Clone, Copy)]
struct Network {
    base: IpAddr,
    prefix: u32,
}

impl Network {
    fn parse(text: &str) -> Option<Self> {
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };
        let base: IpAddr = address.parse().ok()?;
        let bits = match base {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let prefix = match prefix {
            Some(prefix) if prefix.bytes().all(|byte| byte.is_ascii_digit()) => {
                prefix.parse().ok()?
            }
            Some(_) => return None,
            None => bits,
        };
        let network = Self { base, prefix };
        (prefix <= bits && masked(base, prefix) == bits_of(base)).then_some(network)
    }

    fn contains(&self, address: IpAddr) -> bool {
        let address = address.to_canonical();
        let same_family = matches!(
            (self.base, address),
            (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_))
        );
        same_family && masked(address, self.prefix) == masked(self.base, self.prefix)
    }
}

fn bits_of(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(v4) => u128::from(v4.to_bits()),
        IpAddr::V6(v6) => v6.to_bits(),
    }
}

/// Gives the bits of `address` with only the first `prefix` bits kept.
fn masked(address: IpAddr, prefix: u32) -> u128 {
    let width: u32 = match address {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    let host = width.saturating_sub(prefix);
    let mask = u128::MAX.checked_shl(host).unwrap_or(0);
    bits_of(address) & mask
}

/// Gives the client address of a request, or `None` if the source does not give one (ADP-8).
///
/// With [`ClientAddressSource::Proxies`], the service reads the forwarding
/// header only when the peer is a trusted proxy. It reads the chain from the
/// right and skips the trusted hops. An entry with an incorrect format gives
/// `None`: the check fails closed. An IPv4-mapped IPv6 address becomes a plain IPv4 address.
pub(crate) fn client_address(source: &ClientAddressSource, parts: &Parts) -> Option<IpAddr> {
    let peer = parts.extensions.get::<PeerAddress>()?.0.to_canonical();
    let ClientAddressSource::Proxies(proxies) = source else {
        return Some(peer);
    };
    if !proxies.trusts(peer) {
        return Some(peer);
    }
    let mut entries = Vec::new();
    for value in parts.headers.get_all(&proxies.header) {
        let text = value.to_str().ok()?;
        entries.extend(text.split(',').map(str::trim));
    }
    let mut client = None;
    for entry in entries.iter().rev() {
        let address = entry.parse::<IpAddr>().ok()?.to_canonical();
        client = Some(address);
        if !proxies.trusts(address) {
            break;
        }
    }
    client
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::Request;

    fn parts(peer: Option<&str>, forwarded: &[&str]) -> Parts {
        let mut request = Request::builder();
        for value in forwarded {
            request = request.header("x-forwarded-for", *value);
        }
        let mut request = request.body(()).unwrap();
        if let Some(peer) = peer {
            request
                .extensions_mut()
                .insert(PeerAddress(peer.parse().unwrap()));
        }
        request.into_parts().0
    }

    fn proxies() -> ClientAddressSource {
        ClientAddressSource::Proxies(TrustedProxies::new(["10.0.0.0/8", "2001:db8::/32"]).unwrap())
    }

    #[allow(
        clippy::unnecessary_wraps,
        reason = "the result of client_address is an Option"
    )]
    fn address(text: &str) -> Option<IpAddr> {
        Some(text.parse().unwrap())
    }

    #[test]
    fn adp_8_with_no_proxy_configuration_the_peer_address_is_the_client_address() {
        let parts = parts(Some("198.51.100.7"), &["203.0.113.9"]);
        assert_eq!(
            client_address(&ClientAddressSource::Socket, &parts),
            address("198.51.100.7")
        );
    }

    #[test]
    fn adp_8_a_request_with_no_peer_address_has_no_client_address() {
        assert_eq!(
            client_address(&ClientAddressSource::Socket, &parts(None, &[])),
            None
        );
    }

    #[test]
    fn adp_8_the_header_of_a_peer_that_is_not_trusted_is_ignored() {
        let parts = parts(Some("198.51.100.7"), &["203.0.113.9"]);
        assert_eq!(client_address(&proxies(), &parts), address("198.51.100.7"));
    }

    #[test]
    fn adp_8_the_chain_is_read_from_the_right_and_trusted_hops_are_skipped() {
        let parts = parts(Some("10.0.0.1"), &["192.0.2.66, 203.0.113.9", "10.1.2.3"]);
        assert_eq!(client_address(&proxies(), &parts), address("203.0.113.9"));
    }

    #[test]
    fn adp_8_an_entry_with_an_incorrect_format_fails_closed() {
        let parts = parts(Some("10.0.0.1"), &["203.0.113.9, not-an-address"]);
        assert_eq!(client_address(&proxies(), &parts), None);
        let parts = parts_with_bytes(b"203.0.113.9\xff");
        assert_eq!(client_address(&proxies(), &parts), None);
    }

    fn parts_with_bytes(value: &[u8]) -> Parts {
        let mut request = Request::builder()
            .header(
                "x-forwarded-for",
                http::HeaderValue::from_bytes(value).unwrap(),
            )
            .body(())
            .unwrap();
        request
            .extensions_mut()
            .insert(PeerAddress(address("10.0.0.1").unwrap()));
        request.into_parts().0
    }

    #[test]
    fn adp_8_a_trusted_proxy_with_no_header_gives_no_client_address() {
        assert_eq!(
            client_address(&proxies(), &parts(Some("10.0.0.1"), &[])),
            None
        );
    }

    #[test]
    fn adp_8_an_ipv4_mapped_address_becomes_a_plain_ipv4_address() {
        let parts = parts(Some("::ffff:198.51.100.7"), &[]);
        assert_eq!(
            client_address(&ClientAddressSource::Socket, &parts),
            address("198.51.100.7")
        );
        let parts = self::parts(Some("::ffff:10.0.0.1"), &["::ffff:203.0.113.9"]);
        assert_eq!(client_address(&proxies(), &parts), address("203.0.113.9"));
    }

    #[test]
    fn adp_8_a_proxy_network_with_an_incorrect_format_is_a_configuration_error() {
        for entry in [
            "10.0.0.0/33",
            "10.0.0.1/8",
            "10.0.0.0/+8",
            "proxy",
            "10.0.0.0/",
        ] {
            assert_eq!(
                TrustedProxies::new([entry]).unwrap_err(),
                HttpConfigError::MalformedProxyNetwork(entry.to_owned()),
                "{entry}"
            );
        }
        assert!(TrustedProxies::new(["192.0.2.7", "0.0.0.0/0", "::/0"]).is_ok());
    }
}
