//! A compile test of the facade paths (WS-3, ARC-10).
//!
//! An application uses only the facade. This test names the main paths of ARC-10
//! and WS-3 through `pqauth` only. If a path is missing, the test does not compile.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use pqauth::breach::BreachChecker;
use pqauth::events::EventSink;
use pqauth::hooks::Hooks;
use pqauth::limits::RateLimits;
use pqauth::mail::Mailer;
use pqauth::ports::{Clock, Duration, Entropy, HttpClient, KeyValue};
use pqauth::session::SessionConfig;
use pqauth::store::{StoreError, TokenDigest};
use pqauth::users::SignUpMode;
use pqauth::{
    Auth, AuthBuilder, AuthError, BaseUrl, ConfigError, ConfigProblem, ConfigWarning, ErrorCode,
    Keyring, NoBaseUrl, NoStore, RootKey, Runtime, SIGN_IN_FEATURES, SqlCounters, Store, WithStore,
};

/// Names each port trait, to show that the path exists.
#[allow(dead_code, reason = "the type only names the traits")]
type Ports = (
    Box<dyn BreachChecker>,
    Box<dyn EventSink>,
    Box<dyn Hooks>,
    Box<dyn Mailer>,
    Box<dyn Clock>,
    Box<dyn Entropy>,
    Box<dyn HttpClient>,
    Box<dyn KeyValue>,
    Box<dyn Runtime>,
    Box<dyn SqlCounters>,
    Box<dyn Store>,
);

/// Names each type of the builder and of its configuration.
#[allow(dead_code, reason = "the type only names the types")]
type Configuration = (
    AuthBuilder<NoBaseUrl, NoStore>,
    AuthBuilder<BaseUrl, WithStore<()>>,
    Auth,
    ConfigError,
    ConfigWarning,
    Keyring,
    RootKey,
    RateLimits,
    SessionConfig,
    SignUpMode,
    Duration,
    TokenDigest,
);

/// Names the trait of the method `credentials`, in the crate root and in the prelude (ARC-4).
#[cfg(feature = "credentials")]
#[allow(dead_code, reason = "the function only names the trait")]
fn credentials_method<B: pqauth::CredentialsExt + pqauth::prelude::CredentialsExt>() {}

/// Names the trait of the method `passwordless`, in the crate root and in the prelude (ARC-4).
#[cfg(feature = "passwordless")]
#[allow(dead_code, reason = "the function only names the trait")]
fn passwordless_method<B: pqauth::PasswordlessExt + pqauth::prelude::PasswordlessExt>() {}

/// Names the trait of the method `two_factor`, in the crate root and in the prelude (ARC-4).
#[cfg(feature = "two-factor")]
#[allow(dead_code, reason = "the function only names the trait")]
fn two_factor_method<B: pqauth::TwoFactorExt + pqauth::prelude::TwoFactorExt>() {}

/// Names the trait of `import_totp`, in the crate and in the prelude (TFA-3).
#[cfg(feature = "two-factor")]
#[allow(dead_code, reason = "the function only names the trait")]
fn totp_import<A: pqauth::two_factor::TotpImport + pqauth::prelude::TotpImport>() {}

/// Names the trait of the method `oauth_client` and the trait of `provider_token`, in the
/// crate and in the prelude (ARC-4, OAC-6).
#[cfg(feature = "oauth-client")]
#[allow(dead_code, reason = "the function only names the traits")]
fn oauth_client_methods<
    B: pqauth::OAuthClientExt + pqauth::prelude::OAuthClientExt,
    A: pqauth::oauth_client::ProviderTokens + pqauth::prelude::ProviderTokens,
>() {
}

/// Names the trait of the method `tokens` on the builder and the trait of `auth.tokens()`,
/// in the crate and in the prelude (ARC-4, TOK-2).
#[cfg(feature = "tokens")]
#[allow(dead_code, reason = "the function only names the traits")]
fn tokens_methods<
    B: pqauth::TokensExt + pqauth::prelude::TokensExt,
    A: pqauth::tokens::AuthTokens + pqauth::prelude::AuthTokens,
>() {
}

/// Names the trait of the method `api_keys` on the builder and the trait that gives the
/// permissions of a bearer, in the crate and in the prelude (ARC-4, AKY-1).
#[cfg(feature = "api-keys")]
#[allow(dead_code, reason = "the function only names the traits")]
fn api_keys_methods<
    B: pqauth::ApiKeysExt + pqauth::prelude::ApiKeysExt,
    P: pqauth::api_keys::BearerPermissions + pqauth::prelude::BearerPermissions,
>() {
}

/// Names the trait of the method `organizations` on the builder and the trait that gives the
/// server-side functions, in the crate and in the prelude (ARC-4, ORG-4).
#[cfg(feature = "organizations")]
#[allow(dead_code, reason = "the function only names the traits")]
fn organizations_methods<
    B: pqauth::OrganizationsExt + pqauth::prelude::OrganizationsExt,
    A: pqauth::organizations::AuthOrganizations + pqauth::prelude::AuthOrganizations,
>() {
}

/// Names the trait of the method `admin` on the builder and the trait that gives the
/// server-side functions, in the crate and in the prelude (ARC-4, ADM-1).
#[cfg(feature = "admin")]
#[allow(dead_code, reason = "the function only names the traits")]
fn admin_methods<
    B: pqauth::AdminExt + pqauth::prelude::AdminExt,
    A: pqauth::admin::AuthAdmin + pqauth::prelude::AuthAdmin,
>() {
}

/// Names the trait of the method `oauth_provider` on the builder and the trait that gives the
/// server-side functions, in the crate and in the prelude (ARC-4, OAP-11).
#[cfg(feature = "oauth-provider")]
#[allow(dead_code, reason = "the function only names the traits")]
fn oauth_provider_methods<
    B: pqauth::OAuthProviderExt + pqauth::prelude::OAuthProviderExt,
    A: pqauth::oauth_provider::AuthOAuthProvider + pqauth::prelude::AuthOAuthProvider,
>() {
}

#[test]
fn ws_3_the_facade_gives_the_kernel_store_items_in_pqauth_store() {
    let error: AuthError = StoreError::Unavailable.into();
    assert_eq!(error.code(), ErrorCode::Internal);
    assert_eq!(
        SIGN_IN_FEATURES,
        ["credentials", "passwordless", "oauth-client"]
    );
    assert_ne!(
        ConfigProblem::NoSignInMethod {
            features: SIGN_IN_FEATURES
        },
        ConfigProblem::NoRootKey
    );
}

#[cfg(feature = "credentials")]
#[test]
fn ws_3_the_facade_gives_the_credentials_feature_in_pqauth_credentials() {
    let config = pqauth::credentials::CredentialsConfig::default();
    assert!(config.argon2.memory_kib > 0);
}

#[cfg(feature = "passwordless")]
#[test]
fn ws_3_the_facade_gives_the_passwordless_feature_in_pqauth_passwordless() {
    let config = pqauth::passwordless::PasswordlessConfig::default();
    assert!(config.lifetime > Duration::ZERO);
}

#[cfg(feature = "two-factor")]
#[test]
fn ws_3_the_facade_gives_the_two_factor_feature_in_pqauth_two_factor() {
    let config = pqauth::two_factor::TwoFactorConfig::default();
    assert_ne!(config.issuer, "");
}

#[cfg(feature = "tokens")]
#[test]
fn ws_3_cry_13_the_facade_gives_the_tokens_feature_and_the_signer_port() {
    use pqauth::signer::{Signer, SignerError, VerifyingKey};
    use pqauth::tokens::{Audience, TokensConfig};
    let audience = Audience::new("https://api.example.com").lifetime(Duration::from_secs(60));
    let config = TokensConfig::new([audience]);
    assert_eq!(config.audiences.len(), 1);
    let signer: Option<std::sync::Arc<dyn Signer>> = None;
    assert!(signer.is_none());
    assert!(VerifyingKey::from_bytes(&[1; 1952]).is_ok());
    assert!(VerifyingKey::from_bytes(&[1; 1951]).is_err());
    assert_ne!(SignerError::Unavailable, SignerError::Refused);
}

#[cfg(feature = "api-keys")]
#[test]
fn ws_3_aky_1_the_facade_gives_the_api_keys_and_the_types_of_their_configuration() {
    use pqauth::api_keys::{ApiKeysConfig, Bearer, KeyOwner, PermissionSet};
    let config = ApiKeysConfig::with_fixed_permissions(PermissionSet::default());
    assert_eq!(config.max_keys, 50);
    let bearer: Option<(Bearer, KeyOwner)> = None;
    assert!(bearer.is_none());
}

#[cfg(feature = "organizations")]
#[test]
fn ws_3_org_4_the_facade_gives_the_organizations_and_the_types_of_their_configuration() {
    use pqauth::organizations::{AccessControl, Creators, OrganizationsConfig};
    let mut config = OrganizationsConfig::default();
    assert_eq!(config.max_owned, 5);
    config.access = AccessControl::for_organizations();
    config.creators = Creators::AnyUser;
    assert!(config.access.grant_permissions(["owner"]).is_ok());
}

#[cfg(feature = "admin")]
#[test]
fn ws_3_adm_1_the_facade_gives_the_admin_feature_and_the_types_of_its_configuration() {
    use pqauth::admin::{ADMIN_RESOURCES, AccessControl, AdminConfig};
    let mut config = AdminConfig::default();
    assert!(config.require_second_factor);
    config.access = AccessControl::builder()
        .resources(ADMIN_RESOURCES)
        .role("admin", |r| r.allow("user", ["list"]))
        .build()
        .unwrap();
    assert!(config.access.grant_permissions(["admin"]).is_ok());
}

#[cfg(feature = "oauth-provider")]
#[test]
fn ws_3_oap_11_the_facade_gives_the_oauth_provider_and_the_types_of_its_functions() {
    use pqauth::oauth_provider::{
        ClientAuthMethod, ClientCreation, OAuthProviderConfig, ResourceCreation,
    };
    let _ = OAuthProviderConfig::new("/authorize").subject_key_version(1);
    let client = ClientCreation::new("Web", ClientAuthMethod::SecretBasic);
    assert_eq!(client.name, "Web");
    let resource = ResourceCreation::new("https://api.example.com", "API");
    assert_eq!(resource.identifier, "https://api.example.com");
}

#[cfg(feature = "postgres")]
#[test]
fn ws_3_the_facade_gives_the_postgres_store_in_pqauth_store_postgres() {
    let migrations = pqauth::store::postgres::MIGRATIONS;
    assert!(migrations.iter().any(|m| m.namespace == "kernel"));
}

#[cfg(feature = "sqlite")]
#[test]
fn ws_3_the_facade_gives_the_sqlite_store_in_pqauth_store_sqlite() {
    let migrations = pqauth::store::sqlite::MIGRATIONS;
    assert!(migrations.iter().any(|m| m.namespace == "kernel"));
}

/// A compile test. D1 exists only in a Worker, thus a native build of the store crate is empty
/// (ADP-5).
#[cfg(feature = "d1")]
#[test]
fn ws_3_the_facade_gives_the_d1_store_in_pqauth_store_d1() {
    use pqauth::store::d1 as _;
}
