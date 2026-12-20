//! The client address of a request: the header `CF-Connecting-IP` (ADP-5, ADP-8).

use core::net::IpAddr;

use http::HeaderName;
use http::request::Parts;
use pqauth_http::PeerAddress;

/// The header with the address of the client. The platform sets it for a request that comes from
/// the internet. For a different ingress, the caller can write it.
const CONNECTING_IP: HeaderName = HeaderName::from_static("cf-connecting-ip");

/// Puts the address of `CF-Connecting-IP` in a [`PeerAddress`] extension (ADP-8).
///
/// A request with no such header did not come from the internet, for example a request of a service
/// binding. Then a [`PeerAddress`] that the application set stays. A header
/// that is not one valid address removes it: the check fails closed.
pub(crate) fn set_peer(parts: &mut Parts) {
    let mut values = parts.headers.get_all(CONNECTING_IP).iter();
    let Some(first) = values.next() else {
        return;
    };
    let address = first.to_str().ok().and_then(|text| text.parse().ok());
    let address: Option<IpAddr> = address.filter(|_| values.next().is_none());
    parts.extensions.remove::<PeerAddress>();
    if let Some(address) = address {
        parts.extensions.insert(PeerAddress(address));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::Request;

    /// Gives the address that the service gets for the values of `CF-Connecting-IP`, with the
    /// address `set` that the application put in the request extensions.
    fn peer(values: &[&[u8]], set: Option<&str>) -> Option<IpAddr> {
        let (mut parts, ()) = Request::new(()).into_parts();
        for value in values {
            let value = http::HeaderValue::from_bytes(value).unwrap();
            parts.headers.append("cf-connecting-ip", value);
        }
        if let Some(set) = set {
            parts.extensions.insert(PeerAddress(set.parse().unwrap()));
        }
        set_peer(&mut parts);
        parts.extensions.get::<PeerAddress>().map(|peer| peer.0)
    }

    fn address(text: &str) -> Option<IpAddr> {
        text.parse().ok()
    }

    #[test]
    fn adp_5_the_peer_address_is_the_address_of_cf_connecting_ip() {
        assert_eq!(peer(&[b"192.0.2.10"], None), address("192.0.2.10"));
        assert_eq!(peer(&[b"2001:db8::7"], None), address("2001:db8::7"));
    }

    #[test]
    fn adp_8_cf_connecting_ip_wins_over_a_peer_address_that_the_application_set() {
        let set = Some("192.0.2.10");
        assert_eq!(peer(&[b"198.51.100.7"], set), address("198.51.100.7"));
    }

    #[test]
    fn adp_8_with_no_cf_connecting_ip_the_peer_address_of_the_application_stays() {
        assert_eq!(peer(&[], Some("192.0.2.10")), address("192.0.2.10"));
        assert_eq!(peer(&[], None), None);
    }

    #[test]
    fn adp_8_a_cf_connecting_ip_with_an_incorrect_format_fails_closed() {
        for value in [
            b"".as_slice(),
            b"client",
            b"192.0.2.10, 198.51.100.7",
            b"192.0.2.10:443",
            b"192.0.2.10\xff",
        ] {
            assert_eq!(peer(&[value], Some("192.0.2.10")), None, "{value:?}");
        }
        let two = [b"192.0.2.10".as_slice(), b"198.51.100.7"];
        assert_eq!(peer(&two, Some("192.0.2.10")), None);
    }
}
