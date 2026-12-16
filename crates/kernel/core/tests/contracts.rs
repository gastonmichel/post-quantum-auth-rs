//! The registry of the kernel contracts (ARC-5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;

use pqauth_core::contracts::{
    Bearer, Contracts, CredentialResolver, SessionContext, SessionEnricher,
};
use pqauth_core::ports::BoxFuture;
use pqauth_core::{AuthError, Cx};
use pqauth_types::SessionId;

struct Resolver;

impl CredentialResolver for Resolver {
    fn resolve<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _credential: &'a str,
    ) -> BoxFuture<'a, Result<Option<Bearer>, AuthError>> {
        Box::pin(async { Ok(None) })
    }
}

struct Enricher;

impl SessionEnricher for Enricher {
    fn enrich<'a>(
        &'a self,
        _cx: &'a Cx<'a>,
        _session: SessionId,
        _context: &'a mut SessionContext,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async { Ok(()) })
    }
}

#[test]
fn arc_5_the_registry_keeps_each_credential_resolver_in_the_sequence_of_registration() {
    let first: Arc<dyn CredentialResolver> = Arc::new(Resolver);
    let second: Arc<dyn CredentialResolver> = Arc::new(Resolver);
    let mut contracts = Contracts::default();
    contracts.credential_resolver(Arc::clone(&first));
    contracts.credential_resolver(Arc::clone(&second));
    let registered = contracts.credential_resolvers();
    assert_eq!(registered.len(), 2);
    assert!(Arc::ptr_eq(&registered[0], &first));
    assert!(Arc::ptr_eq(&registered[1], &second));
}

#[test]
fn arc_5_the_registry_keeps_each_session_enricher_in_the_sequence_of_registration() {
    let first: Arc<dyn SessionEnricher> = Arc::new(Enricher);
    let second: Arc<dyn SessionEnricher> = Arc::new(Enricher);
    let mut contracts = Contracts::default();
    contracts.session_enricher(Arc::clone(&first));
    contracts.session_enricher(Arc::clone(&second));
    let registered = contracts.session_enrichers();
    assert_eq!(registered.len(), 2);
    assert!(Arc::ptr_eq(&registered[0], &first));
    assert!(Arc::ptr_eq(&registered[1], &second));
}
