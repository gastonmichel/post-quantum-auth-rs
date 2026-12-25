//! The classical passkeys through the facade (PKY-14, WS-3).
//!
//! The cargo feature `interop-classical-webauthn` supplies the verifier. The application must also
//! give the verifier to the passkeys feature. Thus a cargo feature that a different crate enables
//! changes nothing.
#![cfg(all(feature = "passkeys", feature = "interop-classical-webauthn"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use pqauth::ConfigWarning;
use pqauth::interop_classical_webauthn::ClassicalWebAuthn;
use pqauth::passkeys::PasskeysConfig;
use pqauth::prelude::*;
use pqauth_core::deployment::capabilities;
use pqauth_testkit::{TestPorts, builder};

fn auth(config: PasskeysConfig) -> pqauth::Auth {
    let ports = TestPorts::new();
    builder(&ports).unwrap().passkeys(config).build().unwrap()
}

#[test]
fn pky_14_the_cargo_feature_alone_changes_nothing() {
    let config = PasskeysConfig::new("Example");
    assert!(config.classical_verifier.is_none());
    let auth = auth(config);
    assert_eq!(capabilities(&auth).classical_passkeys, Some(false));
    assert!(!auth.warnings().contains(&ConfigWarning::ClassicalPasskeys));
}

#[test]
fn pky_14_the_application_gives_the_verifier_to_the_passkeys_feature() {
    let mut config = PasskeysConfig::new("Example");
    config.classical_verifier = Some(Arc::new(ClassicalWebAuthn::new()));
    let auth = auth(config);
    assert_eq!(capabilities(&auth).classical_passkeys, Some(true));
    assert!(auth.warnings().contains(&ConfigWarning::ClassicalPasskeys));
}
