//! ADP-7: no requests to an address that is not public. The check applies to
//! each address of the lookup, before the client connects.

use std::sync::Arc;

use pqauth_rt::HttpClientError;

use super::support::{MemoryTransport, canned, configured_get, engine, get, no_server};

const OK: &[u8] = b"HTTP/1.1 204 No Content\r\n\r\n";

/// Sends a request to a host that resolves to `addresses`, and returns the
/// result and the count of connections.
async fn send_to(addresses: &[&str]) -> (Result<u16, HttpClientError>, usize) {
    let transport = MemoryTransport::new(canned(OK, Arc::default()));
    let result = engine(addresses, &transport)
        .send(get("https://metadata.example/client.json"))
        .await
        .map(|response| response.status);
    let connects = transport.connects.lock().unwrap().len();
    (result, connects)
}

async fn assert_refused(addresses: &[&str]) {
    for address in addresses {
        assert_eq!(
            send_to(&[address]).await,
            (Err(HttpClientError::ForbiddenAddress), 0),
            "{address}"
        );
    }
}

#[tokio::test]
async fn adp_7_a_public_address_is_permitted() {
    for address in [
        "93.184.216.34",
        "8.8.8.8",
        "2606:4700:4700::1111",
        "100.63.255.255",
        "100.128.0.1",
        "172.15.255.255",
        "172.32.0.1",
        "192.167.255.255",
        "192.169.0.1",
    ] {
        assert_eq!(send_to(&[address]).await, (Ok(204), 1), "{address}");
    }
}

#[tokio::test]
async fn adp_7_a_private_address_is_refused() {
    assert_refused(&[
        "10.0.0.1",
        "10.255.255.255",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
    ])
    .await;
}

#[tokio::test]
async fn adp_7_a_loopback_address_is_refused() {
    assert_refused(&["127.0.0.1", "127.255.0.1", "::1"]).await;
}

#[tokio::test]
async fn adp_7_a_link_local_address_is_refused() {
    assert_refused(&["169.254.169.254", "169.254.0.1", "fe80::1", "febf::1"]).await;
}

#[tokio::test]
async fn adp_7_an_unspecified_address_is_refused() {
    assert_refused(&["0.0.0.0", "0.1.2.3", "::"]).await;
}

#[tokio::test]
async fn adp_7_a_multicast_or_broadcast_address_is_refused() {
    assert_refused(&[
        "224.0.0.1",
        "239.255.255.250",
        "255.255.255.255",
        "240.0.0.1",
        "ff02::1",
    ])
    .await;
}

#[tokio::test]
async fn adp_7_a_shared_address_of_carrier_grade_nat_is_refused() {
    assert_refused(&["100.64.0.1", "100.127.255.254"]).await;
}

#[tokio::test]
async fn adp_7_an_ipv6_address_that_contains_an_ipv4_address_is_refused() {
    // IPv4-mapped (also to a public address), IPv4-compatible, NAT64, 6to4 and Teredo.
    assert_refused(&[
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::ffff:93.184.216.34",
        "::7f00:1",
        "64:ff9b::7f00:1",
        "64:ff9b:1::1",
        "2002:7f00:1::1",
        "2001::1",
    ])
    .await;
}

#[tokio::test]
async fn adp_7_a_unique_local_or_site_local_address_is_refused() {
    assert_refused(&["fc00::1", "fd12:3456::1", "fec0::1"]).await;
}

#[tokio::test]
async fn adp_7_a_documentation_or_benchmarking_address_is_refused() {
    assert_refused(&[
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
        "198.18.0.1",
        "198.19.255.255",
        "2001:db8::1",
        "3fff::1",
        "2001:2::1",
    ])
    .await;
}

#[tokio::test]
async fn adp_7_a_special_purpose_address_is_refused() {
    // IETF protocol assignments, the discard prefix, and IPv6 outside 2000::/3.
    assert_refused(&["192.0.0.8", "192.88.99.1", "100::1", "4000::1", "1::1"]).await;
}

#[tokio::test]
async fn adp_7_a_name_with_one_public_and_one_private_address_is_refused() {
    assert_eq!(
        send_to(&["93.184.216.34", "10.0.0.1"]).await,
        (Err(HttpClientError::ForbiddenAddress), 0)
    );
    assert_eq!(
        send_to(&["10.0.0.1", "93.184.216.34"]).await,
        (Err(HttpClientError::ForbiddenAddress), 0)
    );
}

#[tokio::test]
async fn adp_7_an_ip_literal_in_the_url_is_checked_with_no_lookup() {
    for url in [
        "https://127.0.0.1/",
        "https://[::1]/",
        "https://169.254.169.254/latest",
    ] {
        let transport = MemoryTransport::new(canned(OK, Arc::default()));
        let engine = engine(&["93.184.216.34"], &transport);
        assert_eq!(
            engine.send(get(url)).await,
            Err(HttpClientError::ForbiddenAddress),
            "{url}"
        );
        assert!(transport.connects.lock().unwrap().is_empty());
        assert!(engine.resolver().lookups.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn adp_7_the_hyper_client_refuses_an_address_that_is_not_public() {
    use pqauth_rt::HttpClient;
    let client = crate::HyperClient::new(super::fake_tls::client_config(&[]));
    for url in [
        "https://127.0.0.1/",
        "https://[fd00::1]/",
        "https://169.254.169.254/",
    ] {
        assert_eq!(
            client.send(get(url)).await,
            Err(HttpClientError::ForbiddenAddress),
            "{url}"
        );
    }
}

#[tokio::test]
async fn adp_7_a_request_that_sets_no_source_to_a_private_address_is_refused_with_no_connection() {
    for address in ["10.0.0.1", "127.0.0.1", "169.254.169.254"] {
        let transport = MemoryTransport::new(no_server());
        let result = engine(&[address], &transport)
            .send(get("https://idp.example/token"))
            .await;
        assert_eq!(result, Err(HttpClientError::ForbiddenAddress), "{address}");
        assert!(transport.connects.lock().unwrap().is_empty(), "{address}");
    }
}

#[tokio::test]
async fn adp_7_a_url_from_the_configuration_connects_to_a_private_loopback_or_link_local_address() {
    for address in [
        "10.0.0.1",
        "192.168.1.1",
        "127.0.0.1",
        "::1",
        "169.254.169.254",
        "fe80::1",
    ] {
        let transport = MemoryTransport::new(canned(OK, Arc::default()));
        let result = engine(&[address], &transport)
            .send(configured_get("https://kms.internal.example/sign"))
            .await
            .map(|response| response.status);
        assert_eq!(result, Ok(204), "{address}");
        assert_eq!(transport.connects.lock().unwrap().len(), 1, "{address}");
    }
}

#[tokio::test]
async fn adp_7_an_ip_literal_from_the_configuration_connects_with_no_lookup() {
    let transport = MemoryTransport::new(canned(OK, Arc::default()));
    let engine = engine(&["93.184.216.34"], &transport);
    let result = engine
        .send(configured_get("https://127.0.0.1:8443/token"))
        .await
        .map(|response| response.status);
    assert_eq!(result, Ok(204));
    assert_eq!(
        *transport.connects.lock().unwrap(),
        ["127.0.0.1:8443".parse::<std::net::SocketAddr>().unwrap()]
    );
    assert!(engine.resolver().lookups.lock().unwrap().is_empty());
}

#[tokio::test]
async fn adp_7_a_globally_reachable_special_purpose_address_is_refused() {
    assert_refused(&[
        // In 192.0.0.0/24, which is refused as a whole: PCP and TURN anycast.
        "192.0.0.9",
        "192.0.0.10",
        "192.0.0.255",
        // AS112-v4, AMT and the direct delegation of AS112.
        "192.31.196.1",
        "192.31.196.255",
        "192.52.193.1",
        "192.52.193.255",
        "192.175.48.1",
        "192.175.48.255",
        // In 2001::/23, which is refused as a whole: PCP anycast, AMT, AS112-v6
        // and ORCHID.
        "2001:1::1",
        "2001:3::1",
        "2001:4:112::1",
        "2001:20::1",
        "2001:1ff::1",
        // The direct delegation of AS112 for IPv6.
        "2620:4f:8000::1",
        "2620:4f:8000:ffff::1",
    ])
    .await;
}

#[tokio::test]
async fn adp_7_an_address_next_to_a_special_purpose_range_is_permitted() {
    for address in [
        "192.0.1.1",
        "192.31.195.255",
        "192.31.197.0",
        "192.52.192.255",
        "192.52.194.0",
        "192.175.47.255",
        "192.175.49.0",
        "2001:200::1",
        "2620:4f:7fff:ffff::1",
        "2620:4f:8001::1",
    ] {
        assert_eq!(send_to(&[address]).await, (Ok(204), 1), "{address}");
    }
}

#[tokio::test]
async fn adp_7_a_dummy_or_segment_routing_address_outside_global_unicast_is_refused() {
    assert_refused(&["100:0:0:1::1", "5f00::1", "5f00:ffff::1"]).await;
}
