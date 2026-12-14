//! The builder rule for a sign-in method (WS-3).
//!
//! The facade tells the builder the names of its features that give a sign-in method.
//! Then `build` fails if no registered feature holds a first factor. The facade
//! tests show that the real credentials feature gives a sign-in method.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use pqauth_core::ConfigProblem;
use pqauth_testkit::TestPorts;

/// The facade features that give a sign-in method, in this test.
const SIGN_IN_FEATURES: &[&str] = &["credentials", "passwordless"];

#[test]
fn ws_3_build_names_the_sign_in_features_when_no_feature_gives_a_sign_in_method() {
    let ports = TestPorts::new();
    let result = pqauth_testkit::builder(&ports)
        .unwrap()
        .require_sign_in_method(SIGN_IN_FEATURES)
        .build();
    let error = result.err().unwrap();
    assert_eq!(
        error.problems(),
        [ConfigProblem::NoSignInMethod {
            features: SIGN_IN_FEATURES
        }]
    );
    let text = error.to_string();
    assert!(text.contains("credentials"), "{text}");
    assert!(text.contains("passwordless"), "{text}");
}
