//! Tests of the SQL files and the manifest of the SQLite store (STO-1, STO-10, STO-17, STO-19, QA-12).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

/// Gives the statement files of `sql/`, as paths relative to `sql/`, in a stable sequence.
fn statement_files() -> Vec<String> {
    let mut found = Vec::new();
    for namespace in std::fs::read_dir(root().join("sql")).unwrap() {
        let namespace = namespace.unwrap().path();
        if !namespace.is_dir() {
            continue;
        }
        for file in std::fs::read_dir(&namespace).unwrap() {
            let file = file.unwrap().path();
            if file.extension().is_some_and(|ext| ext == "sql") {
                let relative = file.strip_prefix(root().join("sql")).unwrap();
                found.push(relative.to_str().unwrap().to_owned());
            }
        }
    }
    found.sort();
    found
}

fn text(relative: &str) -> String {
    std::fs::read_to_string(root().join("sql").join(relative)).unwrap()
}

/// The text of a statement with no comment lines.
fn code(relative: &str) -> String {
    text(relative)
        .lines()
        .filter(|line| !line.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The code of a statement with no quoted name and no string. Thus the `?` of a type
/// override in a column name, for example `"method?"`, is not a parameter.
fn unquoted(relative: &str) -> String {
    let mut out = String::new();
    let mut quote = None;
    for c in code(relative).chars() {
        match (quote, c) {
            (None, '\'' | '"') => quote = Some(c),
            (Some(open), c) if c == open => quote = None,
            (None, c) => out.push(c),
            _ => {}
        }
    }
    out
}

fn sources() -> String {
    let mut all = String::new();
    for file in std::fs::read_dir(root().join("src")).unwrap() {
        all.push_str(&std::fs::read_to_string(file.unwrap().path()).unwrap());
    }
    all
}

#[test]
fn sto_17_each_sql_file_starts_with_a_comment_and_has_one_statement() {
    let files = statement_files();
    assert!(files.len() > 10);
    for file in files {
        assert!(text(&file).starts_with("-- "), "{file}");
        let code = code(&file);
        let statement = code.trim_end().trim_end_matches(';');
        assert!(
            !statement.contains(';'),
            "{file} has more than one statement"
        );
    }
}

#[test]
fn sto_17_each_sql_file_has_one_caller() {
    let sources = sources();
    for file in statement_files() {
        let callers = sources.matches(&format!("\"../sql/{file}\"")).count()
            + sources.matches(&format!("\"sql/{file}\"")).count();
        assert_eq!(callers, 1, "{file}");
    }
}

#[test]
fn sto_19_each_statement_that_reads_a_user_examines_deleted_at() {
    let list = std::fs::read_to_string(root().join("sql/deleted_at_exceptions.txt")).unwrap();
    let exceptions: Vec<&str> = list
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| line.split_once(' ').map_or(line, |(file, _)| file))
        .collect();
    let mut users = 0;
    for file in statement_files() {
        let code = code(&file);
        // The deleted_at column is on the principal of the user (STO-20).
        if !code.contains("pqauth_users") && !code.contains("pqauth_principals") {
            continue;
        }
        users += 1;
        let examined = code.contains("pqauth_principals") && code.contains("deleted_at IS NULL");
        assert!(
            examined != exceptions.contains(&file.as_str()),
            "{file}: examine deleted_at, or put the file in the list (but not both)"
        );
    }
    assert!(users >= 3);
    for exception in exceptions {
        assert!(
            statement_files().iter().any(|file| file == exception),
            "{exception}"
        );
    }
}

#[test]
fn sto_1_the_store_crate_has_no_tls_feature_and_no_runtime_feature_of_its_own() {
    let manifest = std::fs::read_to_string(root().join("Cargo.toml")).unwrap();
    assert!(!manifest.contains("tls"));
    // The only cargo features are the features of the feature crates (STO-2).
    let features = manifest.split("\n[features]\n").nth(1).unwrap_or_default();
    for line in features.lines().take_while(|line| !line.starts_with('[')) {
        if let Some((name, value)) = line.split_once(" = ") {
            assert_eq!(value, format!("[\"dep:pqauth-{name}\"]"), "{line}");
        }
    }
    let sqlx = manifest
        .lines()
        .find(|line| line.starts_with("sqlx ="))
        .unwrap();
    for refused in [
        "migrate",
        "\"any\"",
        "json",
        "chrono",
        "default-features = true",
    ] {
        assert!(!sqlx.contains(refused), "{refused}");
    }
    assert!(sqlx.contains("default-features = false"));
}

/// The SQLite files that are not a Postgres file. SQLite cannot write two tables in
/// one statement. Thus a batch of STO-2 runs these files in one transaction. A list gives no
/// count of changed rows, thus `changes_count.sql` reads it (STO-3). SQLite reads the rows after
/// its commit, thus `user_profile_changes.sql` gives the changed fields as integers (STO-3).
const SQLITE_ONLY: [&str; 6] = [
    "kernel/changes_count.sql",
    "kernel/principal_create.sql",
    "kernel/session_method_create.sql",
    "kernel/session_method_upsert.sql",
    "kernel/transaction_begin.sql",
    "kernel/user_profile_changes.sql",
];

/// The Postgres files that are not a SQLite file. SQLite has one writer, and a batch takes
/// the write lock at its start. Thus SQLite needs no statement for these locks.
const POSTGRES_ONLY: [&str; 2] = [
    "kernel/user_challenge_lock.sql",
    "kernel/user_sessions_lock.sql",
];

#[test]
fn sto_10_each_repository_function_has_a_postgres_file_and_a_sqlite_file() {
    let postgres = root().join("../postgres/sql/kernel");
    let mut expected: Vec<String> = std::fs::read_dir(postgres)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "sql"))
        .map(|path| format!("kernel/{}", path.file_name().unwrap().to_str().unwrap()))
        .filter(|file| !POSTGRES_ONLY.contains(&file.as_str()))
        .chain(SQLITE_ONLY.iter().map(|file| (*file).to_owned()))
        .collect();
    expected.sort();
    let found: Vec<String> = statement_files()
        .into_iter()
        .filter(|file| file.starts_with("kernel/"))
        .collect();
    assert!(found.len() > 20);
    assert_eq!(found, expected);
}

#[test]
fn sto_17_the_sqlite_files_use_only_the_question_mark_parameter() {
    // The check finds each other form of a parameter. Thus it can fail.
    for other in ["$1", "?1", ":name", "@name"] {
        assert!(!uses_only_question_marks(other), "{other}");
    }
    assert!(uses_only_question_marks("x = ? AND y = ?"));
    for file in statement_files() {
        assert!(uses_only_question_marks(&unquoted(&file)), "{file}");
    }
}

fn uses_only_question_marks(code: &str) -> bool {
    let chars: Vec<char> = code.chars().collect();
    !chars.iter().enumerate().any(|(index, c)| {
        let next = chars.get(index + 1).copied().unwrap_or(' ');
        match c {
            '$' | '@' => true,
            '?' => next.is_ascii_digit(),
            ':' => next.is_ascii_alphabetic(),
            _ => false,
        }
    })
}

#[test]
fn sto_18_each_sqlite_statement_has_fewer_than_100_parameters() {
    for file in statement_files() {
        let count = unquoted(&file).matches('?').count();
        assert!(count < 100, "{file}: {count}");
    }
}
