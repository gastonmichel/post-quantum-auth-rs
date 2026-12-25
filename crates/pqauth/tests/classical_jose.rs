//! The classical JOSE verifier through the facade (CRY-14, WS-3).
//!
//! The cargo feature `interop-classical-jose` supplies the verifier. The application must also
//! give the verifier to the feature that uses it. Thus the cargo feature alone changes nothing.
#![cfg(feature = "interop-classical-jose")]
#![allow(clippy::unwrap_used)]

use pqauth::ConfigWarning;
use pqauth::interop_classical_jose::ClassicalJose;
use pqauth_core::deployment::capabilities;
use pqauth_core::ports::{ForeignAlg, ForeignVerifier};
use pqauth_testkit::{TestPorts, builder};

#[test]
fn cry_14_the_cargo_feature_alone_changes_nothing() {
    let ports = TestPorts::new();
    let auth = builder(&ports).unwrap().build().unwrap();
    let document = capabilities(&auth);
    // The feature adds no feature of the kernel, no sign-in method and no provider.
    assert_eq!(document.features, Vec::<String>::new());
    assert_eq!(document.sign_in_methods, Vec::<String>::new());
    assert_eq!(document.providers.len(), 0);
    // The only warning is that of a builder with no event sink (PLT-2), with or without the
    // cargo feature.
    assert_eq!(auth.warnings(), [ConfigWarning::NoEventSink]);
}

#[test]
fn cry_14_the_facade_exports_the_verifier() {
    let verifier: std::sync::Arc<dyn ForeignVerifier> = std::sync::Arc::new(ClassicalJose::new());
    assert!(verifier.supports(ForeignAlg::Rs256));
    assert!(!verifier.supports(ForeignAlg::Es256));
}
