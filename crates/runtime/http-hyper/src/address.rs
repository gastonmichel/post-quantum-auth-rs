//! The check of the address that the client connects to (ADP-7).
//!
//! The check permits only public unicast addresses. It refuses each range of
//! the IANA special-purpose address registries, also a range that the registry
//! marks as globally reachable. Examples are AS112 and AMT. These ranges do not
//! contain the server of an identity provider, thus the strict choice costs
//! nothing.
//!
//! For IPv4, the check refuses the ranges in `IPV4_REFUSED`. It refuses
//! `192.0.0.0/24` as a whole, with the PCP and TURN anycast addresses in it.
//!
//! For IPv6, the check permits only `2000::/3`. Thus it refuses the
//! unspecified, loopback, IPv4-mapped, IPv4-compatible, NAT64 (`64:ff9b::/96`
//! and `64:ff9b:1::/48`), discard, dummy, segment routing (`5f00::/16`),
//! unique-local, link-local, site-local and multicast ranges. In `2000::/3`, it refuses the ranges in
//! `IPV6_REFUSED`. It refuses `2001::/23` as a whole, with Teredo, PCP anycast,
//! AMT, AS112-v6, ORCHID and the benchmarking range in it.
//!
//! An IPv6 address that contains an IPv4 address is refused, because a gateway
//! can send it to an internal IPv4 address. Limit: a NAT64 prefix that is
//! specific to a network (RFC 6052) is not in a registry. Thus this table
//! cannot find it, and an address in such a prefix passes the check.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The IPv4 ranges that are not public, as (first address, prefix length).
const IPV4_REFUSED: [([u8; 4], u8); 18] = [
    ([0, 0, 0, 0], 8),       // "This network" and the unspecified address.
    ([10, 0, 0, 0], 8),      // Private.
    ([100, 64, 0, 0], 10),   // Shared address space (carrier-grade NAT).
    ([127, 0, 0, 0], 8),     // Loopback.
    ([169, 254, 0, 0], 16),  // Link-local.
    ([172, 16, 0, 0], 12),   // Private.
    ([192, 0, 0, 0], 24),    // IETF protocol assignments, with PCP and TURN anycast.
    ([192, 0, 2, 0], 24),    // Documentation (TEST-NET-1).
    ([192, 31, 196, 0], 24), // AS112-v4 (globally reachable).
    ([192, 52, 193, 0], 24), // AMT (globally reachable).
    ([192, 88, 99, 0], 24),  // 6to4 relay anycast.
    ([192, 168, 0, 0], 16),  // Private.
    ([192, 175, 48, 0], 24), // Direct delegation AS112 (globally reachable).
    ([198, 18, 0, 0], 15),   // Benchmarking.
    ([198, 51, 100, 0], 24), // Documentation (TEST-NET-2).
    ([203, 0, 113, 0], 24),  // Documentation (TEST-NET-3).
    ([224, 0, 0, 0], 4),     // Multicast.
    ([240, 0, 0, 0], 4),     // Reserved, and the limited broadcast address.
];

/// The IPv6 ranges in `2000::/3` that are not public, as (first address, prefix length).
const IPV6_REFUSED: [(u128, u8); 5] = [
    // IETF protocol assignments: Teredo, PCP anycast, benchmarking, AMT,
    // AS112-v6 and ORCHID.
    (0x2001_0000 << 96, 23),
    (0x2001_0db8 << 96, 32),      // Documentation.
    (0x2002 << 112, 16),          // 6to4.
    (0x2620_004f_8000 << 80, 48), // Direct delegation AS112 (globally reachable).
    (0x3fff << 112, 20),          // Documentation.
];

/// Returns `true` if `address` is a public unicast address.
pub(crate) fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => is_public_v4(address),
        IpAddr::V6(address) => is_public_v6(address),
    }
}

fn is_public_v4(address: Ipv4Addr) -> bool {
    let bits = address.to_bits();
    !IPV4_REFUSED
        .iter()
        .any(|&(first, length)| in_range(bits, Ipv4Addr::from(first).to_bits(), length, 32))
}

fn is_public_v6(address: Ipv6Addr) -> bool {
    let bits = address.to_bits();
    // Only global unicast (2000::/3). The module documentation names the
    // ranges that this refuses.
    in_range(bits, 0x2000 << 112, 3, 128)
        && !IPV6_REFUSED
            .iter()
            .any(|&(first, length)| in_range(bits, first, length, 128))
}

/// Returns `true` if the first `length` bits of `bits` and `first` are equal.
fn in_range<T>(bits: T, first: T, length: u8, width: u8) -> bool
where
    T: Copy + core::ops::Shr<u32, Output = T> + PartialEq,
{
    let shift = u32::from(width - length);
    bits >> shift == first >> shift
}
