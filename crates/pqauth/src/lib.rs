//! The facade of pqauth: the builder, the cargo features and the re-exports.
//!
//! An application depends on `pqauth` and on one adapter (WS-3). This crate gives the
//! kernel API that the application uses. Each facade feature enables one crate, and no
//! feature is on by default. Thus `Cargo.toml` shows the full surface of pqauth:
//!
//! ```toml
//! [dependencies]
//! pqauth = { version = "0.1", features = ["credentials", "postgres"] }
//! pqauth-axum = "0.1"
//! pqauth-runtime-tokio = "0.1"
//! # The application makes the pool. Add the TLS feature of sqlx here (STO-1).
//! sqlx = { version = "0.9", default-features = false, features = ["postgres"] }
//! ```
//!
//! At this time, the facade has these features. The other features of WS-3, for example
//! `sso`, come in a later change.
//!
//! | Feature | Adds | Path |
//! |---|---|---|
//! | `credentials` | `pqauth-credentials` | `pqauth::credentials` |
//! | `passwordless` | `pqauth-passwordless` | `pqauth::passwordless` |
//! | `two-factor` | `pqauth-two-factor` | `pqauth::two_factor` |
//! | `oauth-client` | `pqauth-oauth-client` | `pqauth::oauth_client` |
//! | `tokens` | `pqauth-tokens` | `pqauth::tokens` |
//! | `api-keys` | `pqauth-api-keys` | `pqauth::api_keys` |
//! | `organizations` | `pqauth-organizations` | `pqauth::organizations` |
//! | `admin` | `pqauth-admin` | `pqauth::admin` |
//! | `oauth-provider` | `pqauth-oauth-provider` | `pqauth::oauth_provider` |
//! | `passkeys` | `pqauth-passkeys` | `pqauth::passkeys` |
//! | `interop-classical-webauthn` | `pqauth-interop-classical-webauthn` | `pqauth::interop_classical_webauthn` |
//! | `interop-classical-jose` | `pqauth-interop-classical-jose` | `pqauth::interop_classical_jose` |
//! | `postgres` | `pqauth-store-postgres`, with the SQL of each enabled feature | `pqauth::store::postgres` |
//! | `sqlite` | `pqauth-store-sqlite`, with the SQL of each enabled feature | `pqauth::store::sqlite` |
//! | `d1` | `pqauth-store-d1`, with the SQL of each enabled feature | `pqauth::store::d1` |
//!
//! The facade enables each feature in the selected store crate (STO-2). Thus the
//! application lists each feature one time. pqauth has no TLS feature (STO-1).
//!
//! # The builder
//!
//! Start the builder with [`Auth::builder`] or with [`builder`]. The facade and the kernel
//! have one [`Auth`] type and one [`AuthBuilder`] type (WS-3). The builder has one method
//! for each feature, for example `.credentials(config)` (ARC-4). Rust does not let the
//! facade add a method to the builder of the kernel. Thus a trait gives the method of a
//! feature, and [`prelude`] exports each of these traits.
//!
//! The feature uses the store of the builder. Thus the store must implement the
//! repository trait of the feature (STO-2):
//!
//! ```ignore
//! use pqauth::prelude::*;
//! use pqauth::credentials::CredentialsConfig;
//! use pqauth::store::postgres::PgStore;
//! use pqauth_runtime_tokio::TokioRuntime;
//!
//! let auth = pqauth::Auth::builder()
//!     .base_url("https://app.example.com")?
//!     .keyring(keyring)
//!     .store(PgStore::new(pool.clone()))
//!     .runtime(TokioRuntime::new())
//!     .mailer(mailer)
//!     .counters_sql(PgStore::new(pool))
//!     .credentials(CredentialsConfig::default())
//!     .build()?;
//! ```
//!
//! `build` validates the configuration and gives all problems together (ARC-10). If no
//! feature gives a sign-in method, `build` gives [`ConfigProblem::NoSignInMethod`] with
//! the names of [`SIGN_IN_FEATURES`] (WS-3).
//!
//! A crate such as `pqauth-http` takes the same [`Auth`] value. No conversion is necessary:
//!
//! ```ignore
//! let service = pqauth_http::AuthService::builder(auth).build()?;
//! ```
//!
//! # What the facade does not export
//!
//! The facade exports the supported kernel API by name. It does not export the internal
//! feature contract (ARC-4). The documentation does not show the method `feature` of the
//! builder:
//!
//! ```compile_fail
//! use pqauth::feature::Feature;
//! ```
//!
//! The macro `described!` and its helpers are for the feature crates. The facade does
//! not export them:
//!
//! ```compile_fail
//! pqauth::__described_serde! {}
//! ```

pub use pqauth_core::{
    Auth, AuthBuilder, AuthError, BaseUrl, BoxError, Caller, ConfigError, ConfigProblem,
    ConfigWarning, Cx, ErrorCategory, ErrorCode, FieldError, Keyring, KeyringError, NoBaseUrl,
    NoStore, RootKey, Runtime, SIGN_IN_FEATURES, SqlCounters, Store, Transport, WithStore,
};
pub use pqauth_core::{
    breach, challenge, deletion, describe, device, devices, events, hooks, kernel_routes, limits,
    mail, maintenance, operation, ports, route, session, sessions, sign_in, signer, user, users,
};

/// The credentials feature (cargo feature `credentials`).
#[cfg(feature = "credentials")]
pub use pqauth_credentials as credentials;

/// The passwordless feature (cargo feature `passwordless`).
#[cfg(feature = "passwordless")]
pub use pqauth_passwordless as passwordless;

/// The two-factor feature (cargo feature `two-factor`).
#[cfg(feature = "two-factor")]
pub use pqauth_two_factor as two_factor;

/// The sign-in with an OAuth 2 provider (cargo feature `oauth-client`).
#[cfg(feature = "oauth-client")]
pub use pqauth_oauth_client as oauth_client;

/// The signed access tokens and the key set (cargo feature `tokens`).
#[cfg(feature = "tokens")]
pub use pqauth_tokens as tokens;

/// The API keys (cargo feature `api-keys`).
#[cfg(feature = "api-keys")]
pub use pqauth_api_keys as api_keys;

/// The passkeys: the registration in the account, the list and the sign-in (cargo feature
/// `passkeys`).
#[cfg(feature = "passkeys")]
pub use pqauth_passkeys as passkeys;

/// The verifier of the classical passkeys, ES256 and Ed25519, only as a second factor (cargo
/// feature `interop-classical-webauthn`, PKY-14).
///
/// The cargo feature alone changes nothing. Give the verifier to the passkeys feature:
///
/// ```ignore
/// let mut config = pqauth::passkeys::PasskeysConfig::new("Example");
/// config.classical_verifier = Some(std::sync::Arc::new(
///     pqauth::interop_classical_webauthn::ClassicalWebAuthn::new(),
/// ));
/// ```
#[cfg(feature = "interop-classical-webauthn")]
pub use pqauth_interop_classical_webauthn as interop_classical_webauthn;

/// The verifier of the classical ID tokens: RS256, PS256, ES256 and `EdDSA` (cargo feature
/// `interop-classical-jose`, CRY-14).
///
/// The cargo feature alone changes nothing. The application must also give the verifier to the
/// feature that reads the ID tokens (OAC-12):
///
/// ```ignore
/// let mut config = pqauth::oauth_client::OAuthClientConfig::new(providers);
/// config.classical_verifier = Some(std::sync::Arc::new(
///     pqauth::interop_classical_jose::ClassicalJose::new(),
/// ));
/// ```
#[cfg(feature = "interop-classical-jose")]
pub use pqauth_interop_classical_jose as interop_classical_jose;

/// The organizations, the members, the roles and the invitations (cargo feature `organizations`).
#[cfg(feature = "organizations")]
pub use pqauth_organizations as organizations;

/// The global roles, the admin routes and the bans (cargo feature `admin`).
#[cfg(feature = "admin")]
pub use pqauth_admin as admin;

/// The OAuth 2.1 provider: the clients, the resources, the authorization requests and the
/// consents (cargo feature `oauth-provider`).
#[cfg(feature = "oauth-provider")]
pub use pqauth_oauth_provider as oauth_provider;

/// The error of the repository traits, and the store crates (STO-2, WS-3).
///
/// Each store feature adds one store crate.
pub mod store {
    pub use pqauth_core::store::{StoreError, TokenDigest};

    /// The Cloudflare D1 store (cargo feature `d1`). A native build of this crate is empty,
    /// because D1 exists only in a Worker (ADP-5).
    #[cfg(feature = "d1")]
    pub use pqauth_store_d1 as d1;
    /// The Postgres store (cargo feature `postgres`).
    #[cfg(feature = "postgres")]
    pub use pqauth_store_postgres as postgres;
    /// The SQLite store (cargo feature `sqlite`).
    #[cfg(feature = "sqlite")]
    pub use pqauth_store_sqlite as sqlite;
}

/// Starts a builder of [`Auth`]. This function is the same as [`Auth::builder`].
#[must_use]
pub fn builder() -> AuthBuilder<NoBaseUrl, NoStore> {
    Auth::builder()
}

/// The method of the credentials feature on the builder (cargo feature `credentials`, ARC-4).
///
/// Rust does not let the facade add a method to the builder of the kernel. Thus the
/// facade gives the method with this trait. [`prelude`] exports it.
#[cfg(feature = "credentials")]
pub trait CredentialsExt: Sized {
    /// Adds the credentials feature.
    ///
    /// The feature uses the store of the builder. Thus the store must also implement
    /// the repository trait of the feature (STO-2). The facade enables the SQL of the
    /// feature in the selected store crate (WS-3).
    #[must_use]
    fn credentials(self, config: credentials::CredentialsConfig) -> Self;
}

#[cfg(feature = "credentials")]
impl<U, T> CredentialsExt for AuthBuilder<U, WithStore<T>>
where
    T: credentials::store::CredentialStore + Clone + 'static,
{
    fn credentials(self, config: credentials::CredentialsConfig) -> Self {
        let feature = credentials::Credentials::new(config, self.store_value().clone());
        self.feature(feature)
    }
}

/// The method of the passwordless feature on the builder (cargo feature `passwordless`, ARC-4).
///
/// Rust does not let the facade add a method to the builder of the kernel. Thus the
/// facade gives the method with this trait. [`prelude`] exports it.
#[cfg(feature = "passwordless")]
pub trait PasswordlessExt: Sized {
    /// Adds the passwordless feature.
    ///
    /// The feature uses the store of the builder. Thus the store must also implement
    /// the repository trait of the feature (STO-2). The facade enables the SQL of the
    /// feature in the selected store crate (WS-3).
    #[must_use]
    fn passwordless(self, config: passwordless::PasswordlessConfig) -> Self;
}

#[cfg(feature = "passwordless")]
impl<U, T> PasswordlessExt for AuthBuilder<U, WithStore<T>>
where
    T: passwordless::store::PasswordlessStore + Clone + 'static,
{
    fn passwordless(self, config: passwordless::PasswordlessConfig) -> Self {
        let feature = passwordless::Passwordless::new(config, self.store_value().clone());
        self.feature(feature)
    }
}

/// The method of the two-factor feature on the builder (cargo feature `two-factor`, ARC-4).
///
/// Rust does not let the facade add a method to the builder of the kernel. Thus the
/// facade gives the method with this trait. [`prelude`] exports it.
#[cfg(feature = "two-factor")]
pub trait TwoFactorExt: Sized {
    /// Adds the two-factor feature.
    ///
    /// The feature uses the store of the builder. Thus the store must also implement
    /// the repository trait of the feature (STO-2). The facade enables the SQL of the
    /// feature in the selected store crate (WS-3).
    ///
    /// A second factor is not a sign-in method. Thus the application must also add a
    /// feature of [`SIGN_IN_FEATURES`].
    #[must_use]
    fn two_factor(self, config: two_factor::TwoFactorConfig) -> Self;
}

#[cfg(feature = "two-factor")]
impl<U, T> TwoFactorExt for AuthBuilder<U, WithStore<T>>
where
    T: two_factor::store::TwoFactorStore + Clone + 'static,
{
    fn two_factor(self, config: two_factor::TwoFactorConfig) -> Self {
        let feature = two_factor::TwoFactor::new(config, self.store_value().clone());
        self.feature(feature)
    }
}

/// The method of the oauth-client feature on the builder (cargo feature `oauth-client`, ARC-4).
///
/// Rust does not let the facade add a method to the builder of the kernel. Thus the
/// facade gives the method with this trait. [`prelude`] exports it.
#[cfg(feature = "oauth-client")]
pub trait OAuthClientExt: Sized {
    /// Adds the sign-in with the providers of `config` (OAC-4).
    ///
    /// The feature uses the store of the builder. Thus the store must also implement
    /// the repository trait of the feature (STO-2). The facade enables the SQL of the
    /// feature in the selected store crate (WS-3). The builder must also have an HTTP
    /// client (ADP-7) and a mailer (OAC-5).
    #[must_use]
    fn oauth_client(self, config: oauth_client::OAuthClientConfig) -> Self;
}

#[cfg(feature = "oauth-client")]
impl<U, T> OAuthClientExt for AuthBuilder<U, WithStore<T>>
where
    T: oauth_client::store::OAuthClientStore + Clone + 'static,
{
    fn oauth_client(self, config: oauth_client::OAuthClientConfig) -> Self {
        let feature = oauth_client::OAuthClient::new(config, self.store_value().clone());
        self.feature(feature)
    }
}

/// The method of the tokens feature on the builder (cargo feature `tokens`, ARC-4).
///
/// Rust does not let the facade add a method to the builder of the kernel. Thus the
/// facade gives the method with this trait. [`prelude`] exports it.
#[cfg(feature = "tokens")]
pub trait TokensExt: Sized {
    /// Adds the signed access tokens for the audiences of `config` (TOK-1, TOK-2).
    ///
    /// The feature uses the store of the builder. Thus the store must also implement
    /// the repository trait of the feature (STO-2). The facade enables the SQL of the
    /// feature in the selected store crate (WS-3).
    ///
    /// A token is not a sign-in method. Thus the application must also add a feature of
    /// [`SIGN_IN_FEATURES`].
    #[must_use]
    fn tokens(self, config: tokens::TokensConfig) -> Self;
}

#[cfg(feature = "tokens")]
impl<U, T> TokensExt for AuthBuilder<U, WithStore<T>>
where
    T: tokens::store::TokenStore + Clone + 'static,
{
    fn tokens(self, config: tokens::TokensConfig) -> Self {
        let feature = tokens::TokensFeature::new(config, self.store_value().clone());
        self.feature(feature)
    }
}

/// The method of the API keys on the builder (cargo feature `api-keys`, ARC-4).
///
/// Rust does not let the facade add a method to the builder of the kernel. Thus the
/// facade gives the method with this trait. [`prelude`] exports it.
#[cfg(feature = "api-keys")]
pub trait ApiKeysExt: Sized {
    /// Adds the API keys (AKY-1, AKY-3).
    ///
    /// The feature uses the store of the builder. Thus the store must also implement
    /// the repository trait of the feature (STO-2). The facade enables the SQL of the
    /// feature in the selected store crate (WS-3). The builder must also have a mailer.
    ///
    /// An API key is not a sign-in method. Thus the application must also add a feature of
    /// [`SIGN_IN_FEATURES`].
    #[must_use]
    fn api_keys(self, config: api_keys::ApiKeysConfig) -> Self;
}

#[cfg(feature = "api-keys")]
impl<U, T> ApiKeysExt for AuthBuilder<U, WithStore<T>>
where
    T: api_keys::store::ApiKeyStore + Clone + 'static,
{
    fn api_keys(self, config: api_keys::ApiKeysConfig) -> Self {
        let feature = api_keys::ApiKeysFeature::new(config, self.store_value().clone());
        self.feature(feature)
    }
}

/// The method of the passkeys on the builder (cargo feature `passkeys`, ARC-4).
///
/// Rust does not let the facade add a method to the builder of the kernel. Thus the
/// facade gives the method with this trait. [`prelude`] exports it.
#[cfg(feature = "passkeys")]
pub trait PasskeysExt: Sized {
    /// Adds the registration of a passkey in the account, the list, the new name and the
    /// deletion of the passkeys (PKY-9), and the sign-in with an ML-DSA passkey (PKY-10).
    ///
    /// The relying-party id and the origins have defaults from the base URL. The feature uses
    /// the store of the builder. Thus the store must also implement the repository trait of
    /// the feature (STO-2). The facade enables the SQL of the feature in the selected store
    /// crate (WS-3). The builder must also have a mailer.
    ///
    /// An ML-DSA passkey is a sign-in method. But only a user with a session can register a
    /// passkey. Thus the application must also add a feature of [`SIGN_IN_FEATURES`].
    #[must_use]
    fn passkeys(self, config: passkeys::PasskeysConfig) -> Self;
}

#[cfg(feature = "passkeys")]
impl<T> PasskeysExt for AuthBuilder<BaseUrl, WithStore<T>>
where
    T: passkeys::store::PasskeyStore + Clone + 'static,
{
    fn passkeys(self, config: passkeys::PasskeysConfig) -> Self {
        let store = self.store_value().clone();
        let feature = passkeys::PasskeysFeature::new(config, self.base_url_value(), store);
        self.feature(feature)
    }
}

/// The method of the organizations on the builder (cargo feature `organizations`, ARC-4).
///
/// Rust does not let the facade add a method to the builder of the kernel. Thus the
/// facade gives the method with this trait. [`prelude`] exports it.
#[cfg(feature = "organizations")]
pub trait OrganizationsExt: Sized {
    /// Adds the organizations, the members, the roles and the invitations (ORG-1, ORG-3, ORG-4).
    ///
    /// The server sends a message for each invitation. Thus the application must give a mailer.
    ///
    /// The feature uses the store of the builder. Thus the store must also implement
    /// the repository trait of the feature (STO-2). The facade enables the SQL of the
    /// feature in the selected store crate (WS-3).
    ///
    /// The feature has no sign-in method. Thus the application must also add a feature of
    /// [`SIGN_IN_FEATURES`].
    #[must_use]
    fn organizations(self, config: organizations::OrganizationsConfig) -> Self;
}

#[cfg(feature = "organizations")]
impl<U, T> OrganizationsExt for AuthBuilder<U, WithStore<T>>
where
    T: organizations::store::OrganizationStore + Clone + 'static,
{
    fn organizations(self, config: organizations::OrganizationsConfig) -> Self {
        let store = self.store_value().clone();
        self.feature(organizations::OrganizationsFeature::new(config, store))
    }
}

/// The method of the admin feature on the builder (cargo feature `admin`, ARC-4).
///
/// Rust does not let the facade add a method to the builder of the kernel. Thus the
/// facade gives the method with this trait. [`prelude`] exports it.
#[cfg(feature = "admin")]
pub trait AdminExt: Sized {
    /// Adds the global roles, the admin routes and the bans (ADM-1, ADM-2, ADM-4).
    ///
    /// The feature uses the store of the builder. Thus the store must also implement
    /// the repository trait of the feature (STO-2). The facade enables the SQL of the
    /// feature in the selected store crate (WS-3).
    ///
    /// With the default configuration, an administrator must have a second factor (TFA-8).
    /// Thus the application must also add the two-factor feature. The admin feature has no
    /// sign-in method. Thus the application must also add a feature of [`SIGN_IN_FEATURES`].
    #[must_use]
    fn admin(self, config: admin::AdminConfig) -> Self;
}

#[cfg(feature = "admin")]
impl<U, T> AdminExt for AuthBuilder<U, WithStore<T>>
where
    T: admin::store::AdminStore + Clone + 'static,
{
    fn admin(self, config: admin::AdminConfig) -> Self {
        let store = self.store_value().clone();
        self.feature(admin::AdminFeature::new(config, store))
    }
}

/// The method of the OAuth provider on the builder (cargo feature `oauth-provider`, ARC-4).
///
/// Rust does not let the facade add a method to the builder of the kernel. Thus the
/// facade gives the method with this trait. [`prelude`] exports it.
#[cfg(feature = "oauth-provider")]
pub trait OAuthProviderExt: Sized {
    /// Adds the OAuth provider: the clients and the resources (OAP-11), the authorization requests
    /// and the consents (OAP-7), and the token endpoint (OAP-12).
    ///
    /// The feature uses the store of the builder. Thus the store must also implement
    /// the repository trait of the feature (STO-2). The facade enables the SQL of the
    /// feature in the selected store crate (WS-3).
    ///
    /// The application must also add the tokens feature. The management routes operate only
    /// with the admin feature. The feature has no sign-in method. Thus the application must
    /// also add a feature of [`SIGN_IN_FEATURES`].
    #[must_use]
    fn oauth_provider(self, config: oauth_provider::OAuthProviderConfig) -> Self;
}

#[cfg(feature = "oauth-provider")]
impl<U, T> OAuthProviderExt for AuthBuilder<U, WithStore<T>>
where
    T: oauth_provider::store::OAuthProviderStore + Clone + 'static,
{
    fn oauth_provider(self, config: oauth_provider::OAuthProviderConfig) -> Self {
        let store = self.store_value().clone();
        self.feature(oauth_provider::OAuthProviderFeature::new(config, store))
    }
}

/// The traits that give the method of each feature on the builder (ARC-4).
///
/// Add `use pqauth::prelude::*;` to call the method of a feature, for example
/// `.credentials(config)`.
pub mod prelude {
    #[cfg(feature = "admin")]
    pub use crate::AdminExt;
    #[cfg(feature = "api-keys")]
    pub use crate::ApiKeysExt;
    #[cfg(feature = "credentials")]
    pub use crate::CredentialsExt;
    #[cfg(feature = "oauth-client")]
    pub use crate::OAuthClientExt;
    #[cfg(feature = "oauth-provider")]
    pub use crate::OAuthProviderExt;
    #[cfg(feature = "organizations")]
    pub use crate::OrganizationsExt;
    #[cfg(feature = "passkeys")]
    pub use crate::PasskeysExt;
    #[cfg(feature = "passwordless")]
    pub use crate::PasswordlessExt;
    #[cfg(feature = "tokens")]
    pub use crate::TokensExt;
    #[cfg(feature = "two-factor")]
    pub use crate::TwoFactorExt;
    #[cfg(feature = "admin")]
    pub use crate::admin::AuthAdmin;
    #[cfg(feature = "api-keys")]
    pub use crate::api_keys::BearerPermissions;
    #[cfg(feature = "oauth-client")]
    pub use crate::oauth_client::ProviderTokens;
    #[cfg(feature = "oauth-provider")]
    pub use crate::oauth_provider::AuthOAuthProvider;
    #[cfg(feature = "organizations")]
    pub use crate::organizations::AuthOrganizations;
    #[cfg(feature = "tokens")]
    pub use crate::tokens::AuthTokens;
    #[cfg(feature = "two-factor")]
    pub use crate::two_factor::TotpImport;
}
