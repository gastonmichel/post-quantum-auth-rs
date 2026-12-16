//! The `OpenAPI` document of all features that exist (API-10).
//!
//! The document comes from an `Auth` value with each feature. The fake ports of
//! `pqauth-testkit` make this value. The ports have no effect on the route table.

use pqauth_admin::{AdminConfig, AdminFeature};
use pqauth_api_keys::{ApiKeysConfig, ApiKeysFeature, PermissionSet};
use pqauth_credentials::{Credentials, CredentialsConfig};
use pqauth_oauth_client::{
    DISCORD, GITHUB, OAuthClient, OAuthClientConfig, ProviderConfig, Secret,
};
use pqauth_oauth_provider::{OAuthProviderConfig, OAuthProviderFeature};
use pqauth_organizations::{OrganizationsConfig, OrganizationsFeature};
use pqauth_passwordless::{Passwordless, PasswordlessConfig};
use pqauth_testkit::{FakeHttpClient, TestPorts, builder};
use pqauth_tokens::{Audience, TokensConfig, TokensFeature};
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
    // TFA-6: the document also has the routes that exist only with this setting.
    let mut passwordless = PasswordlessConfig::default();
    passwordless.second_factor = true;
    let auth = builder(&ports)
        .and_then(|builder| {
            builder
                .feature(Credentials::new(
                    CredentialsConfig::default(),
                    ports.store.clone(),
                ))
                .feature(Passwordless::new(passwordless, ports.store.clone()))
                .feature(TwoFactor::new(
                    TwoFactorConfig::default(),
                    ports.store.clone(),
                ))
                .http_client(FakeHttpClient::new())
                .feature(OAuthClient::new(providers(), ports.store.clone()))
                .feature(TokensFeature::new(
                    TokensConfig::new([Audience::new("https://api.example.com")]),
                    ports.store.clone(),
                ))
                .feature(ApiKeysFeature::new(
                    ApiKeysConfig::with_fixed_permissions(PermissionSet::default()),
                    ports.store.clone(),
                ))
                .feature(OrganizationsFeature::new(
                    OrganizationsConfig::default(),
                    ports.store.clone(),
                ))
                .feature(AdminFeature::new(
                    AdminConfig::default(),
                    ports.store.clone(),
                ))
                .feature(OAuthProviderFeature::new(
                    OAuthProviderConfig::new("/authorize"),
                    ports.store.clone(),
                ))
                .build()
        })
        .map_err(|error| format!("{error:?}"))?;
    pqauth_http::openapi::for_auth(&auth).map_err(|error| format!("{error:?}"))
}

/// The built-in providers, with client values that have no effect on the route table.
fn providers() -> OAuthClientConfig {
    let secret = || Secret::new(String::from("client-secret"));
    OAuthClientConfig::new([
        ProviderConfig::new(GITHUB, "client", secret()),
        ProviderConfig::new(DISCORD, "client", secret()),
    ])
}
