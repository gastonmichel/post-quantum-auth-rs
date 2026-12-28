//! The cache of the discovery documents and of the key sets in the configuration (OAC-11).
//!
//! The unit tests of `src/discovery/tests.rs` examine the requests and the cache.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod world;

use pqauth_oauth_client::OAuthClientConfig;
use pqauth_oauth_client::discovery::ProviderCache;
use world::World;

#[test]
fn oac_11_build_sends_no_request_also_with_a_cache_of_the_application() {
    let cache = ProviderCache::new();
    let world = World::configured(|config| config.provider_cache = cache.clone());
    assert_eq!(world.idp.take_requests().len(), 0);
    let world = World::new();
    assert_eq!(world.idp.take_requests().len(), 0);
}

#[test]
fn oac_11_with_no_cache_of_the_application_the_configuration_makes_its_own() {
    let config = OAuthClientConfig::new([]);
    let text = format!("{:?}", config.provider_cache);
    assert_eq!(text, "ProviderCache { entries: 0 }");
}
