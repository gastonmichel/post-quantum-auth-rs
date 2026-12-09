//! The command `check-records` (QA-15). The decision is in `xtask::records`.
//! This module only reads the files.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// The committed list of the Agreed records that have no test, relative to the workspace root.
const LIST: &str = "crates/tools/xtask/records-without-tests.txt";

/// Runs the command if it is the first argument. Otherwise returns `None`.
pub(crate) fn dispatch() -> Option<ExitCode> {
    (std::env::args().nth(1).as_deref() == Some("check-records")).then(check_records)
}

/// Reads the spec, the Rust sources and the list, and examines them.
fn check_records() -> ExitCode {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let mut records = Vec::new();
    for page in files(&root.join("spec"), "html") {
        records.extend(xtask::records::parse_records(&read(&page)));
    }
    if records.is_empty() {
        eprintln!("check-records: the spec gives no decision record");
        return ExitCode::FAILURE;
    }
    let mut tests = Vec::new();
    for source in files(&root.join("crates"), "rs") {
        tests.extend(xtask::records::parse_test_names(&read(&source)));
    }
    let list = read(&root.join(LIST));
    let report = xtask::records::check(&records, &tests, &list);
    for (id, names) in &report.tests {
        eprintln!("check-records: {id}: {}", names.join(", "));
    }
    eprintln!(
        "check-records: {} records, {} records with a test",
        records.len(),
        report.tests.len()
    );
    if report.problems.is_empty() {
        eprintln!("check-records: each Agreed record has a test or is in {LIST} (QA-15)");
        return ExitCode::SUCCESS;
    }
    for problem in &report.problems {
        eprintln!("check-records: {problem:?}");
    }
    ExitCode::FAILURE
}

/// Reads a file as text. A file that cannot be read gives an empty text.
fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|error| {
        eprintln!("check-records: cannot read {}: {error}", path.display());
        String::new()
    })
}

/// Finds the files with the extension `extension` in `folder` and its subfolders.
/// It does not go into a folder with the name `target`.
fn files(folder: &Path, extension: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let Ok(entries) = std::fs::read_dir(folder) else {
        return found;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|entry| entry.path()).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            if path.file_name().is_some_and(|name| name != "target") {
                found.extend(files(&path, extension));
            }
        } else if path.extension().is_some_and(|value| value == extension) {
            found.push(path);
        }
    }
    found
}
