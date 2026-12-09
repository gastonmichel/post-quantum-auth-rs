//! The command `check-records` (QA-15). The decision is in `xtask::records`.
//! This module only reads the files.

use std::path::Path;
use std::process::ExitCode;
use xtask::records_files::{files, read};

/// The committed list of the Agreed records that have no test, relative to the workspace root.
const LIST: &str = "crates/tools/xtask/records-without-tests.txt";

/// Runs the command if it is the first argument. Otherwise returns `None`.
pub(crate) fn dispatch() -> Option<ExitCode> {
    (std::env::args().nth(1).as_deref() == Some("check-records")).then(check_records)
}

/// Reads the spec, the Rust sources and the list, and examines them.
fn check_records() -> ExitCode {
    match scan() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("check-records: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Reads all the files. A file or a folder that cannot be read stops the scan with an error.
fn scan() -> Result<ExitCode, String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let mut records = Vec::new();
    for page in files(&root.join("spec"), "html")? {
        records.extend(xtask::records::parse_records(&read(&page)?));
    }
    if records.is_empty() {
        return Err("the spec gives no decision record".to_owned());
    }
    let mut tests = Vec::new();
    for source in files(&root.join("crates"), "rs")? {
        tests.extend(xtask::records::parse_test_names(&read(&source)?));
    }
    let list = read(&root.join(LIST))?;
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
        return Ok(ExitCode::SUCCESS);
    }
    for problem in &report.problems {
        eprintln!("check-records: {problem:?}");
    }
    Ok(ExitCode::FAILURE)
}
