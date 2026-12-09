//! The Postgres store of pqauth (STO-1, STO-17, STO-18).
//!
//! Each function runs one `.sql` file of the `sql/` directory. The sqlx macros check
//! each file against the schema when the crate compiles. The committed `.sqlx` data
//! lets an application compile the crate with no database.

use chrono::{DateTime, Utc};
use sqlx::PgPool;

/// Adds one to the counter `key` and gives the new count (STO-8).
///
/// The window of a counter starts at its first increment and ends at `window_end`.
/// When the window ended at `now`, the count starts again at one, and the new window
/// ends at `window_end`.
///
/// # Errors
///
/// An error of the database.
pub async fn counter_increment(
    pool: &PgPool,
    key: &str,
    now: DateTime<Utc>,
    window_end: DateTime<Utc>,
) -> Result<i64, sqlx::Error> {
    let row = sqlx::query_file!("sql/kernel/counter_increment.sql", key, now, window_end)
        .fetch_one(pool)
        .await?;
    Ok(row.count)
}
