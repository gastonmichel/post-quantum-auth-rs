//! The Postgres store of pqauth (STO-1, STO-17, STO-18).
//!
//! Each function runs one `.sql` file of the `sql/` directory. The sqlx macros check
//! each file against the schema when the crate compiles. The committed `.sqlx` data
//! lets an application compile the crate with no database.
//!
//! `PgStore` is also the SQL counter store (STO-8). Select it with
//! `builder.counters_sql(PgStore::new(pool))`. The pool can point at a database
//! that is not the primary database. The table `pqauth_counters` is `UNLOGGED`.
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
//! The cargo feature `passkeys` adds the SQL of the passkeys in the same way: the
//! `PasskeyStore` implementation and the migration namespace `passkeys`.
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
mod admin;
#[cfg(feature = "api-keys")]
mod api_keys;
mod challenges;
mod convert;
mod counters;
#[cfg(feature = "credentials")]
mod credentials;
mod devices;
mod error;
#[cfg(feature = "organizations")]
mod invitations;
mod maintenance;
mod migrate;
#[cfg(feature = "oauth-provider")]
mod oauth_authorization;
#[cfg(feature = "oauth-client")]
mod oauth_client;
#[cfg(feature = "oauth-provider")]
mod oauth_logout;
#[cfg(feature = "oauth-provider")]
mod oauth_provider;
#[cfg(feature = "oauth-provider")]
mod oauth_token;
#[cfg(feature = "organizations")]
mod organizations;
#[cfg(feature = "passkeys")]
mod passkeys;
#[cfg(feature = "passwordless")]
mod passwordless;
mod sessions;
mod store;
#[cfg(feature = "tokens")]
mod tokens;
#[cfg(feature = "two-factor")]
mod two_factor;
mod users;

pub use migrate::{CheckError, MIGRATIONS};
pub use store::{PgStore, SchemaNameError};

use sqlx::PgPool;
use time::OffsetDateTime;

/// Converts a count of Unix microseconds to the Rust type of `timestamptz` (STO-4).
///
/// The core has no date-time crate (DEP-2). Thus each function of this crate gets a
/// time as a count of Unix microseconds.
fn offset_date_time(micros: i64) -> Result<OffsetDateTime, sqlx::Error> {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(micros) * 1_000)
        .map_err(|error| sqlx::Error::Encode(Box::new(error)))
}

/// Adds one to the counter `key` and gives the new count and the end of the window
/// of the row (STO-8).
///
/// The window of a counter starts at its first increment and ends at `window_end`.
/// When the window ended at `now`, the count starts again at one, and the new window
/// ends at `window_end`. The times are counts of Unix microseconds (STO-4).
///
/// # Errors
///
/// An error of the database. [`sqlx::Error::Encode`] if a time is outside the
/// range of the `time` crate.
pub async fn counter_increment(
    pool: &PgPool,
    key: &str,
    now: i64,
    window_end: i64,
) -> Result<(i64, i64), sqlx::Error> {
    let now = offset_date_time(now)?;
    let window_end = offset_date_time(window_end)?;
    let row = sqlx::query_file!("sql/kernel/counter_increment.sql", key, now, window_end)
        .fetch_one(pool)
        .await?;
    Ok((row.count, unix_micros(row.window_end)?))
}

/// Converts the Rust type of `timestamptz` to a count of Unix microseconds (STO-4).
fn unix_micros(time: OffsetDateTime) -> Result<i64, sqlx::Error> {
    i64::try_from(time.unix_timestamp_nanos() / 1_000)
        .map_err(|error| sqlx::Error::Decode(Box::new(error)))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use time::{Date, Month, OffsetDateTime};

    fn utc(year: i32, month: Month, day: u8, hms_micro: (u8, u8, u8, u32)) -> OffsetDateTime {
        let (hour, minute, second, micro) = hms_micro;
        Date::from_calendar_date(year, month, day)
            .unwrap()
            .with_hms_micro(hour, minute, second, micro)
            .unwrap()
            .assume_utc()
    }

    #[test]
    fn sto_4_unix_micros_convert_exactly_to_the_time_type() {
        let table = [
            (
                -62_167_219_200_000_000,
                utc(0, Month::January, 1, (0, 0, 0, 0)),
            ),
            (
                253_402_300_799_999_999,
                utc(9999, Month::December, 31, (23, 59, 59, 999_999)),
            ),
            (-1, utc(1969, Month::December, 31, (23, 59, 59, 999_999))),
            (
                -2_203_891_200_000_001,
                utc(1900, Month::February, 28, (23, 59, 59, 999_999)),
            ),
            (0, utc(1970, Month::January, 1, (0, 0, 0, 0))),
            (
                1_796_479_391_000_001,
                utc(2026, Month::December, 5, (14, 3, 11, 1)),
            ),
        ];
        for (micros, expected) in table {
            assert_eq!(
                offset_date_time(micros).unwrap(),
                expected,
                "micros: {micros}"
            );
        }
    }

    #[test]
    fn sto_4_unix_micros_outside_the_range_of_the_time_type_give_an_error() {
        for micros in [i64::MIN, i64::MAX] {
            assert!(
                matches!(offset_date_time(micros), Err(sqlx::Error::Encode(_))),
                "micros: {micros}"
            );
        }
    }
}
