//! The check of the address that the client connects to (ADP-7).
//!
//! The check permits only public unicast addresses. Each address in a range of
//! the IANA special-purpose registries is refused, also when that range is
//! global. An IPv6 address that contains an IPv4 address is refused, because a
//! gateway can send it to an internal IPv4 address.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The IPv4 ranges that are not public, as (first address, prefix length).
const IPV4_REFUSED: [([u8; 4], u8); 15] = [
    ([0, 0, 0, 0], 8),       // "This network" and the unspecified address.
    ([10, 0, 0, 0], 8),      // Private.
    ([100, 64, 0, 0], 10),   // Shared address space (carrier-grade NAT).
    ([127, 0, 0, 0], 8),     // Loopback.
    ([169, 254, 0, 0], 16),  // Link-local.
    ([172, 16, 0, 0], 12),   // Private.
    ([192, 0, 0, 0], 24),    // IETF protocol assignments.
    ([192, 0, 2, 0], 24),    // Documentation (TEST-NET-1).
    ([192, 88, 99, 0], 24),  // 6to4 relay anycast.
    ([192, 168, 0, 0], 16),  // Private.
    ([198, 18, 0, 0], 15),   // Benchmarking.
    ([198, 51, 100, 0], 24), // Documentation (TEST-NET-2).
    ([203, 0, 113, 0], 24),  // Documentation (TEST-NET-3).
    ([224, 0, 0, 0], 4),     // Multicast.
    ([240, 0, 0, 0], 4),     // Reserved, and the limited broadcast address.
];

/// The IPv6 ranges in `2000::/3` that are not public, as (first address, prefix length).
const IPV6_REFUSED: [(u128, u8); 4] = [
    (0x2001_0000 << 96, 23), // IETF protocol assignments, with Teredo and benchmarking.
    (0x2001_0db8 << 96, 32), // Documentation.
    (0x2002 << 112, 16),     // 6to4.
    (0x3fff << 112, 20),     // Documentation.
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
    // Only global unicast (2000::/3). This refuses the unspecified, loopback,
    // IPv4-mapped, IPv4-compatible, NAT64, discard, unique-local, link-local,
    // site-local and multicast ranges.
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
