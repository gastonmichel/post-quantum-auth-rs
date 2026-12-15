//! The `OpenAPI` document of all features that exist (API-10).
//!
//! The document comes from an `Auth` value with each feature. The fake ports of
//! `pqauth-testkit` make this value. The ports have no effect on the route table.

use pqauth_credentials::{Credentials, CredentialsConfig};
use pqauth_passwordless::{Passwordless, PasswordlessConfig};
use pqauth_testkit::{TestPorts, builder};
use pqauth_two_factor::{TwoFactor, TwoFactorConfig};

/// The committed document, relative to the workspace root.
pub const FILE: &str = "openapi.json";

/// Makes the `OpenAPI` document of the kernel routes and the routes of all features.
///
/// # Errors
///
/// Returns the text of the problem when the document cannot be made.
pub fn generate() -> Result<String, String> {
    let ports = TestPorts::new();
    let auth = builder(&ports)
        .and_then(|builder| {
            builder
                .feature(Credentials::new(
                    CredentialsConfig::default(),
                    ports.store.clone(),
                ))
                .feature(Passwordless::new(
                    PasswordlessConfig::default(),
                    ports.store.clone(),
                ))
                .feature(TwoFactor::new(
                    TwoFactorConfig::default(),
                    ports.store.clone(),
                ))
                .build()
        })
        .map_err(|error| format!("{error:?}"))?;
    pqauth_http::openapi::for_auth(&auth).map_err(|error| format!("{error:?}"))
}
