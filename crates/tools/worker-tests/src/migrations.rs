//! The migration files of the SQLite store, with no change (STO-17).

/// One migration file of the SQLite store.
#[derive(Debug, Clone, Copy)]
pub struct File {
    /// The path below `crates/storage/sqlite/migrations`.
    pub path: &'static str,
    /// The text of the file.
    pub sql: &'static str,
}

/// Makes the list of the files. The text comes from the directory of the SQLite store.
macro_rules! files {
    ($($path:literal),* $(,)?) => {
        &[$(File {
            path: $path,
            sql: include_str!(concat!("../../../storage/sqlite/migrations/", $path)),
        }),*]
    };
}

/// Each migration file, in the sequence of the SQLite store.
pub const FILES: &[File] = files![
    "kernel/0001_init.sql",
    "kernel/0002_kernel_tables.sql",
    "credentials/0001_init.sql",
    "passwordless/0001_init.sql",
    "two_factor/0001_init.sql",
    "oauth_client/0001_init.sql",
    "tokens/0001_init.sql",
    "api_keys/0001_init.sql",
    "organizations/0001_init.sql",
    "admin/0001_init.sql",
    "oauth_provider/0001_init.sql",
    "passkeys/0001_init.sql",
];

/// Splits a migration file into its statements. A semicolon in a comment or in a text does not
/// end a statement. The function does not know the body of a trigger.
#[must_use]
pub fn statements(sql: &str) -> Vec<&str> {
    let (mut found, mut start) = (Vec::new(), 0);
    // A statement has text that is not a comment and not a space.
    let (mut in_comment, mut in_text, mut has_code) = (false, false, false);
    let mut previous = ' ';
    for (at, character) in sql.char_indices() {
        match character {
            '\n' if in_comment => in_comment = false,
            _ if in_comment => {}
            '\'' => (in_text, has_code) = (!in_text, true),
            _ if in_text => {}
            '-' if previous == '-' => in_comment = true,
            ';' => {
                found.extend(sql.get(start..at).filter(|_| has_code).map(str::trim));
                (start, has_code) = (at + 1, false);
            }
            '-' => {}
            _ => has_code |= !character.is_whitespace(),
        }
        previous = character;
    }
    found.extend(sql.get(start..).filter(|_| has_code).map(str::trim));
    found
}

#[cfg(test)]
mod tests {
    use super::{FILES, statements};

    #[test]
    fn sto_17_the_test_worker_has_each_migration_of_the_sqlite_store() {
        let expected: Vec<(&str, u32, &str)> = pqauth_store_sqlite::MIGRATIONS
            .iter()
            .map(|migration| (migration.namespace, migration.version, migration.sql))
            .collect();
        let found: Vec<(&str, u32, &str)> = FILES
            .iter()
            .filter_map(|file| {
                let (namespace, name) = file.path.split_once('/')?;
                let version = name.split('_').next()?.parse().ok()?;
                Some((namespace, version, file.sql))
            })
            .collect();
        assert_eq!(found, expected);
    }

    #[test]
    fn sto_17_a_migration_file_splits_into_its_statements() {
        let sql = "-- a; b\nCREATE TABLE a (b TEXT CHECK (b <> ';'));\n\n-- c\nCREATE INDEX d;\n";
        assert_eq!(
            statements(sql),
            [
                "-- a; b\nCREATE TABLE a (b TEXT CHECK (b <> ';'))",
                "-- c\nCREATE INDEX d"
            ]
        );
    }

    #[test]
    fn sto_17_a_comment_after_the_last_statement_is_not_a_statement() {
        assert_eq!(statements("SELECT 1;\n-- the end\n"), ["SELECT 1"]);
    }
}
