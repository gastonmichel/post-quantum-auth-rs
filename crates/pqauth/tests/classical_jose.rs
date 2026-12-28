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

#[cfg(feature = "oauth-client")]
#[test]
fn oac_12_cry_14_the_application_gives_the_verifier_to_the_oauth_client_feature() {
    use pqauth::OAuthClientExt as _;
    use pqauth::oauth_client::{OAuthClientConfig, ProviderConfig, ProviderDefinition, Secret};

    let ports = TestPorts::new();
    let build = |verifier: bool| {
        // The default list of an OpenID Connect provider has only RS256 (OAC-12).
        let definition = ProviderDefinition::oidc("idp", "IdP", "https://idp.example");
        let secret = Secret::new(String::from("client-secret"));
        let mut config = OAuthClientConfig::new([ProviderConfig::new(definition, "id", secret)]);
        if verifier {
            config.classical_verifier = Some(std::sync::Arc::new(ClassicalJose::new()));
        }
        builder(&ports)
            .unwrap()
            .http_client(pqauth_testkit::FakeHttpClient::new())
            .oauth_client(config)
            .build()
    };
    let refused = pqauth::ConfigProblem::SettingOutOfRange {
        feature: pqauth_core::feature::FeatureId::OAuthClient,
        setting: "classical_verifier",
    };
    let error = build(false).err().unwrap();
    assert_eq!(error.problems(), [refused]);
    assert!(build(true).is_ok());
}
