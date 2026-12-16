//! The tests of the facade: the builder, the cargo features and the re-exports (WS-3).
//!
//! CI runs these tests with each set of cargo features. Some tests apply only to one set.
//!
//! A test here does not assert that a store crate has no SQL of a feature. Cargo unifies
//! the features of a shared dependency over the crates of one build. Thus a different
//! crate can enable a feature of the store crate. `cargo xtask check-graph` examines the
//! facade manifest for that rule (WS-3, STO-2).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;

#[cfg(any(
    feature = "credentials",
    feature = "passwordless",
    feature = "two-factor",
    feature = "oauth-client",
    feature = "tokens",
    feature = "api-keys",
    feature = "organizations",
    feature = "admin",
    feature = "oauth-provider"
))]
use pqauth::prelude::*;
use pqauth::{AuthBuilder, BaseUrl, ConfigProblem, WithStore};
use pqauth_testkit::{MemoryKeyValue, MemoryStore, TestPorts, fixtures};

/// Adds the fake ports of `$ports` to the builder `$start`. The builder has no feature.
macro_rules! configured {
    ($start:expr, $ports:expr) => {
        $start
            .base_url(fixtures::BASE_URL)
            .unwrap()
            .store($ports.store.clone())
            .keyring(fixtures::keyring())
            .runtime($ports.runtime())
            .entropy($ports.entropy())
            .mailer($ports.outbox.clone())
            .key_value(MemoryKeyValue::new(Arc::new($ports.clock.clone())))
    };
}

/// A facade builder with the fake ports and no feature.
fn builder(ports: &TestPorts) -> AuthBuilder<BaseUrl, WithStore<MemoryStore>> {
    configured!(pqauth::builder(), ports)
}

#[test]
fn ws_3_the_facade_and_the_kernel_have_one_auth_type() {
    // A compile test: a `pqauth::Auth` value is a `pqauth_core::Auth` value. Thus an
    // application gives it to a crate such as `pqauth-http` with no conversion.
    fn adapter(auth: pqauth_core::Auth) -> pqauth_core::Auth {
        auth
    }
    let _: fn(pqauth::Auth) -> pqauth_core::Auth = adapter;
    let _: fn() -> pqauth_core::AuthBuilder<pqauth::NoBaseUrl, pqauth::NoStore> = pqauth::builder;
    let _: fn() -> pqauth::AuthBuilder<pqauth::NoBaseUrl, pqauth::NoStore> =
        pqauth_core::Auth::builder;
}

#[test]
fn ws_3_auth_builder_of_the_facade_names_the_sign_in_features_without_a_sign_in_method() {
    // ARC-10 shows `pqauth::Auth::builder()` as the entry of an application.
    let ports = TestPorts::new();
    let error = configured!(pqauth::Auth::builder(), ports)
        .build()
        .err()
        .unwrap();
    assert_eq!(
        error.problems(),
        [ConfigProblem::NoSignInMethod {
            features: &["credentials", "passwordless", "oauth-client"]
        }]
    );
}

#[test]
fn ws_3_build_without_a_sign_in_method_names_the_sign_in_features() {
    let ports = TestPorts::new();
    let error = builder(&ports).build().err().unwrap();
    assert_eq!(
        error.problems(),
        [ConfigProblem::NoSignInMethod {
            features: &["credentials", "passwordless", "oauth-client"]
        }]
    );
}

#[cfg(feature = "credentials")]
#[test]
fn ws_3_the_credentials_feature_gives_a_sign_in_method() {
    // ARC-4: one method for each feature. The store of the builder is also the store
    // of the feature (STO-2).
    use pqauth::credentials::CredentialsConfig;
    let ports = TestPorts::new();
    let result = builder(&ports)
        .no_breach_check()
        .credentials(CredentialsConfig::default())
        .build();
    let auth = result.unwrap();
    assert!(auth.routes().count() > 0);
}

#[cfg(feature = "credentials")]
#[test]
fn ws_3_arc_10_auth_builder_takes_the_credentials_feature_and_its_auth_goes_to_the_http_service() {
    // ARC-10 starts with `pqauth::Auth::builder()`. The `Auth` value goes to
    // `pqauth-http` with no `.into()` (WS-3).
    use pqauth::credentials::CredentialsConfig;
    let ports = TestPorts::new();
    let auth: pqauth::Auth = configured!(pqauth::Auth::builder(), ports)
        .no_breach_check()
        .credentials(CredentialsConfig::default())
        .build()
        .unwrap();
    let _service: pqauth_http::AuthServiceBuilder = pqauth_http::AuthService::builder(auth.clone());
    assert!(auth.routes().count() > 0);
}

#[cfg(all(feature = "postgres", feature = "credentials"))]
#[test]
fn ws_3_the_credentials_feature_adds_the_credentials_sql_to_the_postgres_store() {
    let migrations = pqauth::store::postgres::MIGRATIONS;
    assert!(migrations.iter().any(|m| m.namespace == "credentials"));
}

#[cfg(all(feature = "sqlite", feature = "credentials"))]
#[test]
fn ws_3_the_credentials_feature_adds_the_credentials_sql_to_the_sqlite_store() {
    let migrations = pqauth::store::sqlite::MIGRATIONS;
    assert!(migrations.iter().any(|m| m.namespace == "credentials"));
}

#[cfg(feature = "passwordless")]
#[test]
fn ws_3_pwl_1_an_application_with_only_the_passwordless_feature_builds() {
    use pqauth::passwordless::PasswordlessConfig;
    let ports = TestPorts::new();
    let auth = configured!(pqauth::Auth::builder(), ports)
        .passwordless(PasswordlessConfig::default())
        .build()
        .unwrap();
    assert!(auth.routes().any(|r| r.path == "/v1/sign-in/email"));
}

#[cfg(feature = "two-factor")]
#[test]
fn ws_3_arc_5_an_application_with_only_the_two_factor_feature_has_no_sign_in_method() {
    // A second factor is not a first factor.
    use pqauth::two_factor::TwoFactorConfig;
    let ports = TestPorts::new();
    let error = configured!(pqauth::Auth::builder(), ports)
        .two_factor(TwoFactorConfig::default())
        .build()
        .err()
        .unwrap();
    assert_eq!(
        error.problems(),
        [ConfigProblem::NoSignInMethod {
            features: &["credentials", "passwordless", "oauth-client"]
        }]
    );
}

/// Adds the three features to `builder`. The function compiles only if the store `T`
/// implements the repository trait of each feature (STO-2).
#[cfg(all(
    feature = "credentials",
    feature = "passwordless",
    feature = "two-factor"
))]
fn with_all_features<T>(
    builder: AuthBuilder<BaseUrl, WithStore<T>>,
) -> Result<pqauth::Auth, pqauth::ConfigError>
where
    T: pqauth::Store
        + pqauth::credentials::store::CredentialStore
        + pqauth::passwordless::store::PasswordlessStore
        + pqauth::two_factor::store::TwoFactorStore
        + Clone,
{
    builder
        .no_breach_check()
        .credentials(pqauth::credentials::CredentialsConfig::default())
        .passwordless(pqauth::passwordless::PasswordlessConfig::default())
        .two_factor(pqauth::two_factor::TwoFactorConfig::default())
        .build()
}

#[cfg(all(
    feature = "credentials",
    feature = "passwordless",
    feature = "two-factor"
))]
#[test]
fn ws_3_arc_4_the_three_features_build_together() {
    let auth = with_all_features(builder(&TestPorts::new())).unwrap();
    for path in [
        "/v1/sign-in/password",
        "/v1/sign-in/email",
        "/v1/two-factor",
    ] {
        assert!(auth.routes().any(|r| r.path == path), "{path}");
    }
    // Compile tests: the SQL of the three features is in each enabled store crate (WS-3).
    #[cfg(feature = "postgres")]
    let _ = with_all_features::<pqauth::store::postgres::PgStore>;
    #[cfg(feature = "sqlite")]
    let _ = with_all_features::<pqauth::store::sqlite::SqliteStore>;
}

#[cfg(all(feature = "postgres", feature = "passwordless"))]
#[test]
fn ws_3_the_passwordless_feature_adds_the_passwordless_sql_to_the_postgres_store() {
    let migrations = pqauth::store::postgres::MIGRATIONS;
    assert!(migrations.iter().any(|m| m.namespace == "passwordless"));
}

#[cfg(all(feature = "sqlite", feature = "passwordless"))]
#[test]
fn ws_3_the_passwordless_feature_adds_the_passwordless_sql_to_the_sqlite_store() {
    let migrations = pqauth::store::sqlite::MIGRATIONS;
    assert!(migrations.iter().any(|m| m.namespace == "passwordless"));
}

#[cfg(all(feature = "postgres", feature = "two-factor"))]
#[test]
fn ws_3_the_two_factor_feature_adds_the_two_factor_sql_to_the_postgres_store() {
    let migrations = pqauth::store::postgres::MIGRATIONS;
    assert!(migrations.iter().any(|m| m.namespace == "two_factor"));
}

#[cfg(all(feature = "sqlite", feature = "two-factor"))]
#[test]
fn ws_3_the_two_factor_feature_adds_the_two_factor_sql_to_the_sqlite_store() {
    let migrations = pqauth::store::sqlite::MIGRATIONS;
    assert!(migrations.iter().any(|m| m.namespace == "two_factor"));
}

/// Adds the provider GitHub to `builder`. The function compiles only if the store `T`
/// implements the repository trait of the feature (STO-2).
#[cfg(feature = "oauth-client")]
fn with_a_provider<T>(
    builder: AuthBuilder<BaseUrl, WithStore<T>>,
) -> Result<pqauth::Auth, pqauth::ConfigError>
where
    T: pqauth::Store + pqauth::oauth_client::store::OAuthClientStore + Clone,
{
    use pqauth::oauth_client::{GITHUB, OAuthClientConfig, ProviderConfig, Secret};
    let secret = Secret::new(String::from("client-secret"));
    let github = ProviderConfig::new(GITHUB, "client-id", secret);
    builder
        .http_client(pqauth_testkit::FakeHttpClient::new())
        .oauth_client(OAuthClientConfig::new([github]))
        .build()
}

#[cfg(feature = "oauth-client")]
#[test]
fn ws_3_oac_4_an_application_with_only_the_oauth_client_feature_builds() {
    let ports = TestPorts::new();
    let auth = with_a_provider(configured!(pqauth::Auth::builder(), ports)).unwrap();
    let path = "/v1/oauth/callback/{provider}";
    assert!(auth.routes().any(|r| r.path == path));
    // OAC-6: the prelude gives the server-side function.
    let user = fixtures::user_id(1);
    let error = pqauth_testkit::now_or_never(auth.provider_token(user, "github"))
        .unwrap()
        .unwrap_err();
    assert_eq!(error.code(), pqauth::ErrorCode::NotFound);
    // Compile tests: the SQL of the feature is in each enabled store crate (WS-3).
    #[cfg(feature = "postgres")]
    let _ = with_a_provider::<pqauth::store::postgres::PgStore>;
    #[cfg(feature = "sqlite")]
    let _ = with_a_provider::<pqauth::store::sqlite::SqliteStore>;
}

#[cfg(all(
    feature = "credentials",
    feature = "passwordless",
    feature = "two-factor",
    feature = "oauth-client"
))]
#[test]
fn ws_3_arc_4_the_oauth_client_feature_builds_with_the_three_other_features() {
    let ports = TestPorts::new();
    let builder = configured!(pqauth::Auth::builder(), ports)
        .no_breach_check()
        .credentials(pqauth::credentials::CredentialsConfig::default())
        .passwordless(pqauth::passwordless::PasswordlessConfig::default())
        .two_factor(pqauth::two_factor::TwoFactorConfig::default());
    let auth = with_a_provider(builder).unwrap();
    for path in [
        "/v1/sign-in/password",
        "/v1/sign-in/email",
        "/v1/two-factor",
        "/v1/oauth/callback/{provider}",
    ] {
        assert!(auth.routes().any(|r| r.path == path), "{path}");
    }
}

#[cfg(all(feature = "postgres", feature = "oauth-client"))]
#[test]
fn ws_3_the_oauth_client_feature_adds_the_oauth_client_sql_to_the_postgres_store() {
    let migrations = pqauth::store::postgres::MIGRATIONS;
    assert!(migrations.iter().any(|m| m.namespace == "oauth_client"));
}

#[cfg(all(feature = "sqlite", feature = "oauth-client"))]
#[test]
fn ws_3_the_oauth_client_feature_adds_the_oauth_client_sql_to_the_sqlite_store() {
    let migrations = pqauth::store::sqlite::MIGRATIONS;
    assert!(migrations.iter().any(|m| m.namespace == "oauth_client"));
}

/// Adds the tokens feature to `builder`. The function compiles only if the store `T`
/// implements the repository trait of the feature (STO-2).
#[cfg(feature = "tokens")]
fn with_tokens<T>(
    builder: AuthBuilder<BaseUrl, WithStore<T>>,
) -> Result<pqauth::Auth, pqauth::ConfigError>
where
    T: pqauth::Store + pqauth::tokens::store::TokenStore + Clone,
{
    use pqauth::tokens::{Audience, TokensConfig};
    let config = TokensConfig::new([Audience::new("https://api.example.com")]);
    builder.tokens(config).build()
}

#[cfg(feature = "tokens")]
#[test]
fn ws_3_arc_5_an_application_with_only_the_tokens_feature_has_no_sign_in_method() {
    let ports = TestPorts::new();
    let error = with_tokens(configured!(pqauth::Auth::builder(), ports))
        .err()
        .unwrap();
    assert_eq!(
        error.problems(),
        [ConfigProblem::NoSignInMethod {
            features: &["credentials", "passwordless", "oauth-client"]
        }]
    );
    // Compile tests: the SQL of the feature is in each enabled store crate (WS-3).
    #[cfg(feature = "postgres")]
    let _ = with_tokens::<pqauth::store::postgres::PgStore>;
    #[cfg(feature = "sqlite")]
    let _ = with_tokens::<pqauth::store::sqlite::SqliteStore>;
}

#[cfg(all(feature = "credentials", feature = "tokens"))]
#[test]
fn ws_3_tok_2_the_tokens_feature_builds_with_the_credentials_feature() {
    let ports = TestPorts::new();
    let builder = configured!(pqauth::Auth::builder(), ports)
        .no_breach_check()
        .credentials(pqauth::credentials::CredentialsConfig::default());
    let auth = with_tokens(builder).unwrap();
    for path in ["/v1/token", "/v1/jwks", "/.well-known/jwks.json"] {
        assert!(auth.routes().any(|r| r.path == path), "{path}");
    }
    // The prelude gives the server-side functions.
    let keys = pqauth_testkit::now_or_never(auth.tokens().keys()).unwrap();
    assert_eq!(keys.unwrap(), []);
}

#[cfg(all(feature = "postgres", feature = "tokens"))]
#[test]
fn ws_3_the_tokens_feature_adds_the_tokens_sql_to_the_postgres_store() {
    let migrations = pqauth::store::postgres::MIGRATIONS;
    assert!(migrations.iter().any(|m| m.namespace == "tokens"));
}

#[cfg(all(feature = "sqlite", feature = "tokens"))]
#[test]
fn ws_3_the_tokens_feature_adds_the_tokens_sql_to_the_sqlite_store() {
    let migrations = pqauth::store::sqlite::MIGRATIONS;
    assert!(migrations.iter().any(|m| m.namespace == "tokens"));
}

/// Adds the API keys to `builder`. The function compiles only if the store `T` implements
/// the repository trait of the feature (STO-2).
#[cfg(feature = "api-keys")]
fn with_api_keys<T>(
    builder: AuthBuilder<BaseUrl, WithStore<T>>,
) -> Result<pqauth::Auth, pqauth::ConfigError>
where
    T: pqauth::Store + pqauth::api_keys::store::ApiKeyStore + Clone,
{
    use pqauth::api_keys::{ApiKeysConfig, PermissionSet};
    let permissions: PermissionSet = ["project:read"]
        .iter()
        .map(|p| p.parse().unwrap())
        .collect();
    builder
        .api_keys(ApiKeysConfig::with_fixed_permissions(permissions))
        .build()
}

#[cfg(feature = "api-keys")]
#[test]
fn ws_3_arc_5_an_application_with_only_the_api_keys_feature_has_no_sign_in_method() {
    let ports = TestPorts::new();
    let error = with_api_keys(configured!(pqauth::Auth::builder(), ports))
        .err()
        .unwrap();
    assert_eq!(
        error.problems(),
        [ConfigProblem::NoSignInMethod {
            features: &["credentials", "passwordless", "oauth-client"]
        }]
    );
    // Compile tests: the SQL of the feature is in each enabled store crate (WS-3).
    #[cfg(feature = "postgres")]
    let _ = with_api_keys::<pqauth::store::postgres::PgStore>;
    #[cfg(feature = "sqlite")]
    let _ = with_api_keys::<pqauth::store::sqlite::SqliteStore>;
}

#[cfg(all(feature = "credentials", feature = "api-keys"))]
#[test]
fn ws_3_aky_1_the_api_keys_feature_builds_with_the_credentials_feature() {
    let ports = TestPorts::new();
    let builder = configured!(pqauth::Auth::builder(), ports)
        .no_breach_check()
        .credentials(pqauth::credentials::CredentialsConfig::default());
    let auth = with_api_keys(builder).unwrap();
    for path in [
        "/v1/api-keys",
        "/v1/principals/{id}/api-keys",
        "/v1/identity",
    ] {
        assert!(auth.routes().any(|r| r.path == path), "{path}");
    }
}

#[cfg(all(feature = "postgres", feature = "api-keys"))]
#[test]
fn ws_3_the_api_keys_feature_adds_its_sql_to_the_postgres_store() {
    let migrations = pqauth::store::postgres::MIGRATIONS;
    assert!(migrations.iter().any(|m| m.namespace == "api_keys"));
}

#[cfg(all(feature = "sqlite", feature = "api-keys"))]
#[test]
fn ws_3_the_api_keys_feature_adds_its_sql_to_the_sqlite_store() {
    let migrations = pqauth::store::sqlite::MIGRATIONS;
    assert!(migrations.iter().any(|m| m.namespace == "api_keys"));
}

/// Adds the organizations to `builder`. The function compiles only if the store `T` implements
/// the repository trait of the feature (STO-2).
#[cfg(feature = "organizations")]
fn with_organizations<T>(
    builder: AuthBuilder<BaseUrl, WithStore<T>>,
) -> Result<pqauth::Auth, pqauth::ConfigError>
where
    T: pqauth::Store + pqauth::organizations::store::OrganizationStore + Clone,
{
    let config = pqauth::organizations::OrganizationsConfig::default();
    builder.organizations(config).build()
}

#[cfg(feature = "organizations")]
#[test]
fn ws_3_arc_5_an_application_with_only_the_organizations_feature_has_no_sign_in_method() {
    let ports = TestPorts::new();
    let error = with_organizations(configured!(pqauth::Auth::builder(), ports))
        .err()
        .unwrap();
    assert_eq!(
        error.problems(),
        [ConfigProblem::NoSignInMethod {
            features: &["credentials", "passwordless", "oauth-client"]
        }]
    );
    // Compile tests: the SQL of the feature is in each enabled store crate (WS-3).
    #[cfg(feature = "postgres")]
    let _ = with_organizations::<pqauth::store::postgres::PgStore>;
    #[cfg(feature = "sqlite")]
    let _ = with_organizations::<pqauth::store::sqlite::SqliteStore>;
}

#[cfg(all(feature = "credentials", feature = "organizations"))]
#[test]
fn ws_3_org_1_the_organizations_feature_builds_with_the_credentials_feature() {
    let ports = TestPorts::new();
    let builder = configured!(pqauth::Auth::builder(), ports)
        .no_breach_check()
        .credentials(pqauth::credentials::CredentialsConfig::default());
    let auth = with_organizations(builder).unwrap();
    for path in [
        "/v1/organizations",
        "/v1/organizations/{org}/members",
        "/v1/session/organization",
        "/v1/organizations/{org}/invitations",
        "/v1/invitations/accept",
    ] {
        assert!(auth.routes().any(|r| r.path == path), "{path}");
    }
}

#[cfg(all(feature = "postgres", feature = "organizations"))]
#[test]
fn ws_3_the_organizations_feature_adds_its_sql_to_the_postgres_store() {
    let migrations = pqauth::store::postgres::MIGRATIONS;
    assert!(migrations.iter().any(|m| m.namespace == "organizations"));
}

#[cfg(all(feature = "sqlite", feature = "organizations"))]
#[test]
fn ws_3_the_organizations_feature_adds_its_sql_to_the_sqlite_store() {
    let migrations = pqauth::store::sqlite::MIGRATIONS;
    assert!(migrations.iter().any(|m| m.namespace == "organizations"));
}

/// Adds the admin feature to `builder`. The function compiles only if the store `T` implements
/// the repository trait of the feature (STO-2).
#[cfg(feature = "admin")]
fn with_admin<T>(
    builder: AuthBuilder<BaseUrl, WithStore<T>>,
) -> Result<pqauth::Auth, pqauth::ConfigError>
where
    T: pqauth::Store + pqauth::admin::store::AdminStore + Clone,
{
    builder.admin(pqauth::admin::AdminConfig::default()).build()
}

#[cfg(feature = "admin")]
#[test]
fn ws_3_arc_5_an_application_with_only_the_admin_feature_has_no_sign_in_method() {
    let ports = TestPorts::new();
    let error = with_admin(configured!(pqauth::Auth::builder(), ports))
        .err()
        .unwrap();
    assert!(
        error.problems().contains(&ConfigProblem::NoSignInMethod {
            features: &["credentials", "passwordless", "oauth-client"]
        }),
        "{error:?}"
    );
    // Compile tests: the SQL of the feature is in each enabled store crate (WS-3).
    #[cfg(feature = "postgres")]
    let _ = with_admin::<pqauth::store::postgres::PgStore>;
    #[cfg(feature = "sqlite")]
    let _ = with_admin::<pqauth::store::sqlite::SqliteStore>;
}

#[cfg(all(feature = "credentials", feature = "two-factor", feature = "admin"))]
#[test]
fn ws_3_adm_1_the_admin_feature_builds_with_a_sign_in_method_and_a_second_factor() {
    let ports = TestPorts::new();
    let builder = configured!(pqauth::Auth::builder(), ports)
        .no_breach_check()
        .credentials(pqauth::credentials::CredentialsConfig::default())
        .two_factor(pqauth::two_factor::TwoFactorConfig::default());
    let auth = with_admin(builder).unwrap();
    for path in [
        "/v1/admin/users",
        "/v1/admin/users/count",
        "/v1/admin/users/{id}",
        "/v1/admin/users/{id}/roles",
        "/v1/admin/users/{id}/ban",
    ] {
        assert!(auth.routes().any(|r| r.path == path), "{path}");
    }
}

#[cfg(all(feature = "postgres", feature = "admin"))]
#[test]
fn ws_3_the_admin_feature_adds_its_sql_to_the_postgres_store() {
    let migrations = pqauth::store::postgres::MIGRATIONS;
    assert!(migrations.iter().any(|m| m.namespace == "admin"));
}

#[cfg(all(feature = "sqlite", feature = "admin"))]
#[test]
fn ws_3_the_admin_feature_adds_its_sql_to_the_sqlite_store() {
    let migrations = pqauth::store::sqlite::MIGRATIONS;
    assert!(migrations.iter().any(|m| m.namespace == "admin"));
}

/// Adds the OAuth provider to `builder`. The function compiles only if the store `T` implements
/// the repository trait of the feature (STO-2).
#[cfg(feature = "oauth-provider")]
fn with_oauth_provider<T>(
    builder: AuthBuilder<BaseUrl, WithStore<T>>,
) -> Result<pqauth::Auth, pqauth::ConfigError>
where
    T: pqauth::Store + pqauth::oauth_provider::store::OAuthProviderStore + Clone,
{
    let config = pqauth::oauth_provider::OAuthProviderConfig::new("/authorize");
    builder.oauth_provider(config).build()
}

#[cfg(feature = "oauth-provider")]
#[test]
fn ws_3_oap_11_an_application_with_only_the_oauth_provider_feature_has_no_tokens_feature() {
    let ports = TestPorts::new();
    let error = with_oauth_provider(configured!(pqauth::Auth::builder(), ports))
        .err()
        .unwrap();
    for problem in [
        ConfigProblem::NoSignInMethod {
            features: &["credentials", "passwordless", "oauth-client"],
        },
        ConfigProblem::MissingFeature {
            feature: pqauth_core::feature::FeatureId::OAuthProvider,
            necessary: pqauth_core::feature::FeatureId::Tokens,
        },
    ] {
        assert!(error.problems().contains(&problem), "{error:?}");
    }
    // Compile tests: the SQL of the feature is in each enabled store crate (WS-3).
    #[cfg(feature = "postgres")]
    let _ = with_oauth_provider::<pqauth::store::postgres::PgStore>;
    #[cfg(feature = "sqlite")]
    let _ = with_oauth_provider::<pqauth::store::sqlite::SqliteStore>;
}

#[cfg(all(
    feature = "credentials",
    feature = "tokens",
    feature = "oauth-provider"
))]
#[test]
fn ws_3_oap_11_the_oauth_provider_builds_with_a_sign_in_method_and_the_tokens_feature() {
    let ports = TestPorts::new();
    let builder = configured!(pqauth::Auth::builder(), ports)
        .no_breach_check()
        .credentials(pqauth::credentials::CredentialsConfig::default())
        .tokens(pqauth::tokens::TokensConfig::new([]));
    let auth = with_oauth_provider(builder).unwrap();
    for path in [
        "/v1/oauth/clients",
        "/v1/oauth/clients/{id}",
        "/v1/oauth/clients/{id}/rotate-secret",
        "/v1/admin/oauth/resources",
        "/v1/admin/oauth/resources/{id}",
    ] {
        assert!(auth.routes().any(|r| r.path == path), "{path}");
    }
}

#[cfg(all(feature = "postgres", feature = "oauth-provider"))]
#[test]
fn ws_3_the_oauth_provider_feature_adds_its_sql_to_the_postgres_store() {
    let migrations = pqauth::store::postgres::MIGRATIONS;
    assert!(migrations.iter().any(|m| m.namespace == "oauth_provider"));
}

#[cfg(all(feature = "sqlite", feature = "oauth-provider"))]
#[test]
fn ws_3_the_oauth_provider_feature_adds_its_sql_to_the_sqlite_store() {
    let migrations = pqauth::store::sqlite::MIGRATIONS;
    assert!(migrations.iter().any(|m| m.namespace == "oauth_provider"));
}
