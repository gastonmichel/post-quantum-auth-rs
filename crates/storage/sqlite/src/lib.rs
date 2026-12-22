//! The SQLite store of pqauth (STO-1, STO-17, STO-18).
//!
//! Each function runs one `.sql` file of the `sql/` directory. The sqlx macros check
//! each file against the schema when the crate compiles. The committed `.sqlx` data
//! lets an application compile the crate with no database.
//!
//! The files use only the `?` parameter, because the D1 store reads the same files
//! (STO-17). A time is a count of Unix microseconds, and an identifier is its text
//! form (STO-4).
//!
//! `SqliteStore` is also the SQL counter store (STO-8). We recommend a separate
//! database file for the counters. Thus the counter writes do not go to the main
//! database:
//!
//! ```ignore
//! let builder = builder
//!     .store(SqliteStore::new(main_pool))
//!     .counters_sql(SqliteStore::new(counter_pool));
//! ```
//!
//! The cargo feature `credentials` adds the SQL of the credentials feature: the
//! dependency on `pqauth-credentials`, the `CredentialStore` implementation and the
//! migration namespace `credentials` (STO-2). It is off by default. The facade of pqauth
//! enables it when the application enables its feature `credentials` (WS-3).
//!
//! The cargo feature `passwordless` adds the SQL of the passwordless feature in the same
//! way: the dependency on `pqauth-passwordless`, the `PasswordlessStore` implementation and
//! the migration namespace `passwordless` (STO-2). It is off by default.
//!
//! The cargo feature `two-factor` adds the SQL of the two-factor feature in the same way:
//! the `TwoFactorStore` implementation and the migration namespace `two_factor`.
//!
//! The cargo feature `oauth-client` adds the SQL of the sign-in with a provider in the same
//! way: the `OAuthClientStore` implementation and the migration namespace `oauth_client`.
//!
//! The cargo feature `tokens` adds the SQL of the signing keys in the same way: the
//! `TokenStore` implementation and the migration namespace `tokens`.
//!
//! The cargo feature `api-keys` adds the SQL of the API keys in the same way: the
//! `ApiKeyStore` implementation and the migration namespace `api_keys`.
//!
//! The cargo feature `organizations` adds the SQL of the organizations in the same way: the
//! `OrganizationStore` implementation and the migration namespace `organizations`. The
//! deletion and the restore of a user then also change the count of the owners (ORG-4).
//!
//! The cargo feature `admin` adds the SQL of the administrators in the same way: the
//! `AdminStore` implementation and the migration namespace `admin`.
//!
//! The cargo feature `oauth-provider` adds the SQL of the clients and the resources of the OAuth
//! provider in the same way: the `OAuthProviderStore` implementation and the migration
//! namespace `oauth_provider`.
//!
//! The cargo feature `passkeys` adds the SQL of the passkeys in the same way: the `PasskeyStore`
//! implementation and the migration namespace `passkeys`.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

#[cfg(feature = "admin")]
#[doc(hidden)]
#[allow(missing_docs, clippy::missing_errors_doc)]
pub mod admin;
#[cfg(feature = "api-keys")]
#[doc(hidden)]
#[allow(missing_docs, clippy::missing_errors_doc)]
pub mod api_keys;
#[doc(hidden)]
#[allow(missing_docs, clippy::missing_errors_doc)]
pub mod challenges;
mod convert;
#[doc(hidden)]
#[allow(missing_docs, clippy::missing_errors_doc)]
pub mod counters;
#[cfg(feature = "credentials")]
#[doc(hidden)]
#[allow(missing_docs, clippy::missing_errors_doc)]
pub mod credentials;
#[doc(hidden)]
#[allow(missing_docs, clippy::missing_errors_doc)]
pub mod devices;
#[cfg(not(target_arch = "wasm32"))]
mod error;
#[cfg(feature = "organizations")]
#[doc(hidden)]
#[allow(missing_docs, clippy::missing_errors_doc)]
pub mod invitations;
#[doc(hidden)]
pub mod list;
#[cfg(not(target_arch = "wasm32"))]
mod list_run;
#[doc(hidden)]
#[allow(missing_docs, clippy::missing_errors_doc)]
pub mod maintenance;
#[cfg(not(target_arch = "wasm32"))]
mod migrate;
#[doc(hidden)]
pub mod migrations;
#[cfg(feature = "oauth-provider")]
#[doc(hidden)]
#[allow(missing_docs, clippy::missing_errors_doc)]
pub mod oauth_authorization;
#[cfg(feature = "oauth-client")]
#[doc(hidden)]
#[allow(missing_docs, clippy::missing_errors_doc)]
pub mod oauth_client;
#[cfg(feature = "oauth-provider")]
#[doc(hidden)]
#[allow(missing_docs, clippy::missing_errors_doc)]
pub mod oauth_logout;
#[cfg(feature = "oauth-provider")]
#[doc(hidden)]
#[allow(missing_docs, clippy::missing_errors_doc)]
pub mod oauth_provider;
#[cfg(feature = "oauth-provider")]
#[doc(hidden)]
#[allow(missing_docs, clippy::missing_errors_doc)]
pub mod oauth_token;
#[cfg(feature = "organizations")]
#[doc(hidden)]
#[allow(missing_docs, clippy::missing_errors_doc)]
pub mod organizations;
#[cfg(feature = "passkeys")]
#[doc(hidden)]
#[allow(missing_docs, clippy::missing_errors_doc)]
pub mod passkeys;
#[cfg(feature = "passwordless")]
#[doc(hidden)]
#[allow(missing_docs, clippy::missing_errors_doc)]
pub mod passwordless;
#[allow(clippy::missing_errors_doc)]
mod purge_plan;
#[doc(hidden)]
#[allow(missing_docs, clippy::missing_errors_doc)]
pub mod sessions;
#[cfg(not(target_arch = "wasm32"))]
mod store;
#[cfg(feature = "tokens")]
#[doc(hidden)]
#[allow(missing_docs, clippy::missing_errors_doc)]
pub mod tokens;
#[cfg(feature = "two-factor")]
#[doc(hidden)]
#[allow(missing_docs, clippy::missing_errors_doc)]
pub mod two_factor;
#[doc(hidden)]
#[allow(missing_docs, clippy::missing_errors_doc)]
pub mod users;

#[cfg(not(target_arch = "wasm32"))]
pub use migrate::CheckError;
pub use migrations::MIGRATIONS;
#[cfg(not(target_arch = "wasm32"))]
pub use store::SqliteStore;

#[cfg(not(target_arch = "wasm32"))]
use sqlx::{Row as _, SqlitePool};

/// Adds one to the counter `key` and gives the new count and the end of the window
/// of the row (STO-8).
///
/// The window of a counter starts at its first increment and ends at `window_end`.
/// When the window ended at `now`, the count starts again at one, and the new window
/// ends at `window_end`. The times are counts of Unix microseconds (STO-4).
///
/// # Errors
///
/// An error of the database.
#[cfg(not(target_arch = "wasm32"))]
pub async fn counter_increment(
    pool: &SqlitePool,
    key: &str,
    now: i64,
    window_end: i64,
) -> Result<(i64, i64), sqlx::Error> {
    let increment = counters::increment_counter(key, now, window_end).into_statement();
    let row = list_run::query(increment).fetch_one(pool).await?;
    Ok((row.try_get("count")?, row.try_get("window_end")?))
}
