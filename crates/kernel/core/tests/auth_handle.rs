//! The ports and the settings that the `Auth` handle gives back (ADP-7, SES-2).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use core::time::Duration;

use pqauth_core::session::SessionConfig;
use pqauth_testkit::TestPorts;

#[test]
fn adp_7_the_auth_handle_gives_the_configured_http_client() {
    let ports = TestPorts::new();
    let auth = pqauth_testkit::builder(&ports).unwrap().build().unwrap();
    assert!(auth.http_client().is_some());
}

#[test]
fn ses_2_the_auth_handle_gives_the_configured_session_settings() {
    let ports = TestPorts::new();
    let mut config = SessionConfig::default();
    config.touch_interval = Duration::from_mins(2);
    config.password_reset_page = String::from("/new-password");
    let auth = pqauth_testkit::builder(&ports)
        .unwrap()
        .sessions(config.clone())
        .build()
        .unwrap();
    assert_eq!(auth.session_config(), &config);
}
