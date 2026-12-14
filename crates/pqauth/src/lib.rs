//! The facade of pqauth: the builder, the cargo features and the re-exports.
//!
//! An application depends on `pqauth` and on one adapter (WS-3). This crate gives the
//! kernel API that the application uses. Each facade feature enables one crate, and no
//! feature is on by default. Thus `Cargo.toml` shows the full surface of pqauth:
//!
//! ```toml
//! [dependencies]
//! pqauth = { version = "0.1", features = ["credentials", "two-factor", "tokens", "postgres"] }
//! pqauth-axum = "0.1"
//! pqauth-runtime-tokio = "0.1"
//! ```
//!
//! The features `two-factor` and `tokens` come in a later change. At this time, the
//! facade has these features:
//!
//! | Feature | Adds | Path |
//! |---|---|---|
//! | `credentials` | `pqauth-credentials` | `pqauth::credentials` |
//! | `postgres` | `pqauth-store-postgres`, with the SQL of each enabled feature | `pqauth::store::postgres` |
//! | `sqlite` | `pqauth-store-sqlite`, with the SQL of each enabled feature | `pqauth::store::sqlite` |
//!
//! The facade enables each feature in the selected store crate (STO-2). Thus the
//! application lists each feature one time. pqauth has no TLS feature (STO-1). The
//! application makes the pool, and it selects the TLS feature of sqlx in its own manifest.
//!
//! Start the builder with [`builder`]. If no feature gives a sign-in method, `build`
//! gives an error that names the features:
//!
//! ```ignore
//! use pqauth::credentials::{Credentials, CredentialsConfig};
//! use pqauth::store::postgres::PgStore;
//!
//! let auth = pqauth::builder()
//!     .base_url("https://app.example.com")?
//!     .keyring(keyring)
//!     .store(PgStore::new(pool.clone()))
//!     .runtime(TokioRuntime::new())
//!     .mailer(mailer)
//!     .counters_sql(PgStore::new(pool.clone()))
//!     .feature(Credentials::new(CredentialsConfig::default(), PgStore::new(pool)))
//!     .build()?;
//! ```

pub use pqauth_core::*;

/// The credentials feature (cargo feature `credentials`).
#[cfg(feature = "credentials")]
pub use pqauth_credentials as credentials;

/// The store crates. Each store feature adds one store crate (WS-3).
pub mod store {
    /// The Postgres store (cargo feature `postgres`).
    #[cfg(feature = "postgres")]
    pub use pqauth_store_postgres as postgres;
    /// The SQLite store (cargo feature `sqlite`).
    #[cfg(feature = "sqlite")]
    pub use pqauth_store_sqlite as sqlite;
}

/// The facade features that give a sign-in method (WS-3).
pub const SIGN_IN_FEATURES: &[&str] = &["credentials"];

/// Starts a builder of [`Auth`].
///
/// If no feature gives a sign-in method, `build` gives
/// [`ConfigProblem::NoSignInMethod`] with the names of [`SIGN_IN_FEATURES`].
#[must_use]
pub fn builder() -> AuthBuilder<NoBaseUrl, NoStore> {
    Auth::builder().require_sign_in_method(SIGN_IN_FEATURES)
}
