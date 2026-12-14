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
//! `two-factor` and `tokens`, come in a later change.
//!
//! | Feature | Adds | Path |
//! |---|---|---|
//! | `credentials` | `pqauth-credentials` | `pqauth::credentials` |
//! | `postgres` | `pqauth-store-postgres`, with the SQL of each enabled feature | `pqauth::store::postgres` |
//! | `sqlite` | `pqauth-store-sqlite`, with the SQL of each enabled feature | `pqauth::store::sqlite` |
//!
//! The facade enables each feature in the selected store crate (STO-2). Thus the
//! application lists each feature one time. pqauth has no TLS feature (STO-1).
//!
//! # The builder
//!
//! Start the builder with [`Auth::builder`] or with [`builder`]. The builder has one
//! method for each feature, for example `.credentials(config)` (ARC-4). The feature uses
//! the store of the builder. Thus the store must implement the repository trait of the
//! feature (STO-2):
//!
//! ```ignore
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
//! [`Auth`] contains the handle of the kernel. A crate such as `pqauth-http` takes the
//! handle of the kernel. Use `auth.into()` to give it:
//!
//! ```ignore
//! let service = pqauth_http::AuthService::builder(auth.into()).build()?;
//! ```
//!
//! # What the facade does not export
//!
//! The facade exports the supported kernel API by name. It does not export the internal
//! feature contract (ARC-4):
//!
//! ```compile_fail
//! use pqauth::feature::Feature;
//! ```
//!
//! The facade does not give the builder of the kernel. That builder has the hidden
//! methods `feature` and `require_sign_in_method` (ARC-4, WS-3):
//!
//! ```compile_fail
//! let _ = pqauth::Auth::builder().require_sign_in_method(&[]);
//! ```
//!
//! The macro `described!` and its helpers are for the feature crates. The facade does
//! not export them:
//!
//! ```compile_fail
//! pqauth::__described_serde! {}
//! ```

pub use pqauth_core::{
    AuthError, BaseUrl, BoxError, Caller, ConfigError, ConfigProblem, ConfigWarning, Cx,
    ErrorCategory, ErrorCode, FieldError, Keyring, KeyringError, NoBaseUrl, RootKey, Runtime,
    SqlCounters, Store, Transport,
};
pub use pqauth_core::{
    breach, challenge, deletion, describe, device, devices, events, hooks, kernel_routes, limits,
    mail, maintenance, operation, ports, route, session, sessions, sign_in, user, users,
};

/// The credentials feature (cargo feature `credentials`).
#[cfg(feature = "credentials")]
pub use pqauth_credentials as credentials;

/// The error of the repository traits, and the store crates (STO-2, WS-3).
///
/// Each store feature adds one store crate.
pub mod store {
    pub use pqauth_core::store::{StoreError, TokenDigest};

    /// The Postgres store (cargo feature `postgres`).
    #[cfg(feature = "postgres")]
    pub use pqauth_store_postgres as postgres;
    /// The SQLite store (cargo feature `sqlite`).
    #[cfg(feature = "sqlite")]
    pub use pqauth_store_sqlite as sqlite;
}

/// The facade features that give a sign-in method (WS-3).
pub const SIGN_IN_FEATURES: &[&str] = &["credentials"];

/// Starts a builder of [`Auth`]. This function is the same as [`Auth::builder`].
#[must_use]
pub fn builder() -> AuthBuilder<NoBaseUrl, NoStore> {
    Auth::builder()
}

/// The handle of pqauth (ARC-3, ARC-10).
///
/// This type contains the [`pqauth_core::Auth`] handle of the kernel and gives its
/// methods. Use [`From`] to give the kernel handle to a crate that takes it, for
/// example `pqauth-http`.
#[derive(Clone)]
pub struct Auth(pqauth_core::Auth);

impl Auth {
    /// Starts a builder of [`Auth`].
    ///
    /// If no feature gives a sign-in method, `build` gives
    /// [`ConfigProblem::NoSignInMethod`] with the names of [`SIGN_IN_FEATURES`] (WS-3).
    #[must_use]
    pub fn builder() -> AuthBuilder<NoBaseUrl, NoStore> {
        AuthBuilder {
            kernel: pqauth_core::Auth::builder().require_sign_in_method(SIGN_IN_FEATURES),
            store: NoStore,
        }
    }
}

impl core::ops::Deref for Auth {
    type Target = pqauth_core::Auth;

    fn deref(&self) -> &pqauth_core::Auth {
        &self.0
    }
}

impl From<Auth> for pqauth_core::Auth {
    fn from(auth: Auth) -> Self {
        auth.0
    }
}

/// The typestate of a builder with no store.
#[derive(Debug)]
pub struct NoStore;

/// The typestate of a builder with a store of the type `T`.
///
/// The builder keeps the type of the store. Thus the method of a feature can
/// require that the store implements the repository trait of that feature (STO-2).
#[derive(Debug)]
pub struct WithStore<T>(T);

/// The builder of [`Auth`] (ARC-4, ARC-10).
///
/// Each method gives its value to the builder of the kernel.
pub struct AuthBuilder<U, S> {
    kernel: pqauth_core::AuthBuilder<U, pqauth_core::NoStore>,
    store: S,
}

impl<U, S> AuthBuilder<U, S> {
    fn kernel(
        self,
        change: impl FnOnce(
            pqauth_core::AuthBuilder<U, pqauth_core::NoStore>,
        ) -> pqauth_core::AuthBuilder<U, pqauth_core::NoStore>,
    ) -> Self {
        Self {
            kernel: change(self.kernel),
            store: self.store,
        }
    }

    /// Sets the root key ring. The highest version is the current key.
    ///
    /// [`Keyring::new`] and [`RootKey::from_base64url`] validate the keys (CRY-3).
    /// There is no default key (POL-7).
    #[must_use]
    pub fn keyring(self, keyring: Keyring) -> Self {
        self.kernel(|kernel| kernel.keyring(keyring))
    }

    /// Sets the clock, the timer, the spawner, the blocking port and the entropy source.
    #[must_use]
    pub fn runtime(self, runtime: impl Runtime) -> Self {
        self.kernel(|kernel| kernel.runtime(runtime))
    }

    /// Sets the entropy source. It replaces the source of the runtime (for tests).
    #[must_use]
    pub fn entropy(self, entropy: impl ports::Entropy + 'static) -> Self {
        self.kernel(|kernel| kernel.entropy(entropy))
    }

    /// Sets the mailer.
    #[must_use]
    pub fn mailer(self, mailer: impl mail::Mailer + 'static) -> Self {
        self.kernel(|kernel| kernel.mailer(mailer))
    }

    /// Sets the HTTP client.
    #[must_use]
    pub fn http_client(self, client: impl ports::HttpClient + 'static) -> Self {
        self.kernel(|kernel| kernel.http_client(client))
    }

    /// Selects the counter store: an implementation of the `KeyValue` port
    /// from the application (STO-8).
    #[must_use]
    pub fn key_value(self, store: impl ports::KeyValue + 'static) -> Self {
        self.kernel(|kernel| kernel.key_value(store))
    }

    /// Selects the SQL counter store of a store crate (STO-8).
    #[must_use]
    pub fn counters_sql(self, counters: impl SqlCounters) -> Self {
        self.kernel(|kernel| kernel.counters_sql(counters))
    }

    /// Sets the settings of the sessions (SES-2).
    #[must_use]
    pub fn sessions(self, config: session::SessionConfig) -> Self {
        self.kernel(|kernel| kernel.sessions(config))
    }

    /// Sets the rate limits (ARC-7).
    #[must_use]
    pub fn rate_limits(self, limits: limits::RateLimits) -> Self {
        self.kernel(|kernel| kernel.rate_limits(limits))
    }

    /// Sets the sign-up mode (ARC-13).
    #[must_use]
    pub fn sign_up_mode(self, mode: users::SignUpMode) -> Self {
        self.kernel(|kernel| kernel.sign_up_mode(mode))
    }

    /// Sets the sink of the audit events (PLT-2).
    #[must_use]
    pub fn event_sink(self, sink: impl events::EventSink + 'static) -> Self {
        self.kernel(|kernel| kernel.event_sink(sink))
    }

    /// Sets the lifecycle hooks of the application (ARC-8).
    #[must_use]
    pub fn hooks(self, hooks: impl hooks::Hooks + 'static) -> Self {
        self.kernel(|kernel| kernel.hooks(hooks))
    }

    /// Sets the time limit of each hook (ARC-8). The default is 2 seconds.
    #[must_use]
    pub fn hook_time_limit(self, limit: ports::Duration) -> Self {
        self.kernel(|kernel| kernel.hook_time_limit(limit))
    }

    /// Sets the breach checker (CRD-7).
    #[must_use]
    pub fn breach_checker(self, checker: impl breach::BreachChecker + 'static) -> Self {
        self.kernel(|kernel| kernel.breach_checker(checker))
    }

    /// Stops the warning [`ConfigWarning::NoBreachChecker`] (CRD-7).
    #[must_use]
    pub fn no_breach_check(self) -> Self {
        self.kernel(pqauth_core::AuthBuilder::no_breach_check)
    }

    /// Sets the retention time of a deleted user (STO-9, STO-19).
    #[must_use]
    pub fn retention_time(self, time: ports::Duration) -> Self {
        self.kernel(|kernel| kernel.retention_time(time))
    }
}

impl<S> AuthBuilder<NoBaseUrl, S> {
    /// Sets the base URL of the application: an origin such as `https://app.example.com`.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigProblem::MalformedBaseUrl`] if the text is not an origin in its canonical form.
    pub fn base_url(self, url: &str) -> Result<AuthBuilder<BaseUrl, S>, ConfigError> {
        Ok(AuthBuilder {
            kernel: self.kernel.base_url(url)?,
            store: self.store,
        })
    }
}

impl<U> AuthBuilder<U, NoStore> {
    /// Sets the store: the implementation of the kernel repository traits.
    #[must_use]
    pub fn store<T: Store>(self, store: T) -> AuthBuilder<U, WithStore<T>> {
        AuthBuilder {
            kernel: self.kernel,
            store: WithStore(store),
        }
    }
}

#[cfg(feature = "credentials")]
impl<U, T> AuthBuilder<U, WithStore<T>>
where
    T: credentials::store::CredentialStore + Clone + 'static,
{
    /// Adds the credentials feature (cargo feature `credentials`, ARC-4).
    ///
    /// The feature uses the store of the builder. Thus the store must also implement
    /// the repository trait of the feature (STO-2). The facade enables the SQL of the
    /// feature in the selected store crate (WS-3).
    #[must_use]
    pub fn credentials(self, config: credentials::CredentialsConfig) -> Self {
        let feature = credentials::Credentials::new(config, self.store.0.clone());
        Self {
            kernel: self.kernel.feature(feature),
            store: self.store,
        }
    }
}

impl<T: Store> AuthBuilder<BaseUrl, WithStore<T>> {
    /// Validates the configuration and makes the [`Auth`] handle.
    ///
    /// # Errors
    ///
    /// Returns a [`ConfigError`] with each problem that the builder found, not only the first.
    pub fn build(self) -> Result<Auth, ConfigError> {
        self.kernel.store(self.store.0).build().map(Auth)
    }
}
