//! The Postgres store and its optional schema setting (STO-2, STO-16).

use core::fmt;

use sqlx::PgPool;

/// The longest schema name that Postgres accepts.
const MAX_SCHEMA_LEN: usize = 63;

/// The kernel repository traits on Postgres (STO-2).
///
/// The application makes the pool, with its own TLS selection (STO-1).
#[derive(Debug, Clone)]
pub struct PgStore {
    pub(crate) pool: PgPool,
    pub(crate) schema: Option<String>,
}

/// The schema name has a character that is not permitted, or it is too long (STO-16).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaNameError;

impl fmt::Display for SchemaNameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "a schema name has only lower-case letters, digits and underscores, \
             with a maximum of 63 characters",
        )
    }
}

impl std::error::Error for SchemaNameError {}

impl PgStore {
    /// Makes a store on `pool`. Postgres finds the tables through the search path of
    /// the connection, and the store does not examine the schema (STO-16).
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool, schema: None }
    }

    /// Puts all pqauth tables in the schema `name` (STO-16).
    ///
    /// The runner creates the tables in this schema. The check at startup refuses a
    /// connection whose search path finds `pqauth_migrations` in a different schema.
    ///
    /// # Errors
    ///
    /// [`SchemaNameError`] if `name` is empty, is longer than 63 characters, or has a
    /// character that is not a lower-case letter, a digit or an underscore.
    pub fn schema(self, name: &str) -> Result<Self, SchemaNameError> {
        if !schema_name_is_valid(name) {
            return Err(SchemaNameError);
        }
        Ok(Self {
            schema: Some(name.to_owned()),
            ..self
        })
    }
}

/// The rule of STO-16 for a schema name.
fn schema_name_is_valid(name: &str) -> bool {
    let permitted = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_';
    !name.is_empty() && name.len() <= MAX_SCHEMA_LEN && name.chars().all(permitted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sto_16_a_schema_name_has_only_lower_case_letters_digits_and_underscores() {
        for name in ["auth", "pqauth_2", "_x", &"a".repeat(63)] {
            assert!(schema_name_is_valid(name), "{name}");
        }
        for name in [
            "",
            "Auth",
            "a-b",
            "a.b",
            "a\"b",
            "a b",
            "é",
            &"a".repeat(64),
        ] {
            assert!(!schema_name_is_valid(name), "{name}");
        }
    }
}
