//! The table of the Durable Object is the table of the SQLite store (STO-8, STO-18).

/// The file that the Durable Object runs.
const OBJECT: &str = include_str!("../sql/counters_create.sql");

/// The migration file of the SQLite store, which the sqlx macros examine.
const STORE: &str = include_str!("../../sqlite/migrations/kernel/0001_init.sql");

/// Gives the text without the comments and the spaces at the start and the end of a line.
fn code(sql: &str) -> Vec<&str> {
    let lines = sql.lines().map(str::trim);
    lines
        .filter(|line| !line.is_empty() && !line.starts_with("--"))
        .collect()
}

/// The object runs the statements of the SQLite store. Thus the two tables must be equal.
#[test]
fn sto_8_the_object_has_the_counter_table_of_the_sqlite_store() {
    assert!(STORE.contains("CREATE TABLE pqauth_counters"));
    let object = OBJECT.replace(" IF NOT EXISTS", "");
    assert_eq!(code(&object), code(STORE));
}
