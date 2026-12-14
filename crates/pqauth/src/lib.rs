//! The facade of pqauth: the builder, the cargo features and the re-exports.
//!
//! This crate gives the kernel API that an application uses (WS-3).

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
