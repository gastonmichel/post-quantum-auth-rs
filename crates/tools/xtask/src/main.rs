//! `cargo xtask`: the CI entry points of the pqauth workspace.
//!
//! Commands:
//!
//! - `check-graph`: examines the dependency graph of the workspace (WS-2).
//! - `check-owners`: reads the owners of each crate from crates.io (DEP-1).
//! - `check-records`: each Agreed decision record has a test with its name (QA-15).
//! - `test` and `db prepare`: start the Postgres server of the tests (QA-16, STO-18).
//! - `check-store-package`: builds an application from the packed store crate (QA-12).

mod postgres_commands;
mod records_command;
mod store_package_command;

use std::path::Path;
use std::process::{Command, ExitCode};

fn main() -> ExitCode {
    if let Some(code) = records_command::dispatch() {
        return code;
    }
    if let Some(code) = postgres_commands::dispatch() {
        return code;
    }
    if let Some(code) = store_package_command::dispatch() {
        return code;
    }
    match std::env::args().nth(1).as_deref() {
        Some("check-graph") => check_graph(),
        Some("check-owners") => check_owners(),
        _ => {
            eprintln!("usage: cargo xtask check-graph | check-owners");
            ExitCode::FAILURE
        }
    }
}

/// The exceptions table of DEP-1, relative to the workspace root.
const EXCEPTIONS: &str = "supply-chain/owner-exceptions.json";

/// A generic User-Agent for crates.io. It contains no personal data.
const USER_AGENT: &str = "pqauth-xtask-check-owners";

/// Applies the owner rule of DEP-1 to the crates of the lockfile.
/// The decision is in `xtask::owners`. This function only reads the files and the network.
fn check_owners() -> ExitCode {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .args([
            "metadata",
            "--format-version",
            "1",
            "--all-features",
            "--locked",
        ])
        .arg("--manifest-path")
        .arg(root.join("Cargo.toml"))
        .output();
    let metadata = match output {
        Ok(output) if output.status.success() => serde_json::from_slice(&output.stdout),
        Ok(output) => {
            eprintln!(
                "check-owners: cargo metadata failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            return ExitCode::FAILURE;
        }
        Err(error) => {
            eprintln!("check-owners: cargo metadata did not start: {error}");
            return ExitCode::FAILURE;
        }
    };
    let Ok(metadata) = metadata else {
        eprintln!("check-owners: cannot parse the output of cargo metadata");
        return ExitCode::FAILURE;
    };
    let exceptions = std::fs::read(root.join(EXCEPTIONS))
        .map_err(|error| error.to_string())
        .and_then(|bytes| serde_json::from_slice(&bytes).map_err(|error| error.to_string()))
        .and_then(|file| xtask::owners::parse_exceptions(&file));
    let exceptions = match exceptions {
        Ok(exceptions) => exceptions,
        Err(error) => {
            eprintln!("check-owners: cannot read {EXCEPTIONS}: {error}");
            return ExitCode::FAILURE;
        }
    };
    let subjects = xtask::owners::subjects(&metadata);
    let mut owners = std::collections::BTreeMap::new();
    for (index, subject) in subjects.iter().enumerate() {
        if index > 0 {
            // The crawler policy of crates.io permits one request each second.
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        match fetch_owners(&subject.name) {
            Some(found) => {
                eprintln!(
                    "check-owners: {}: {} users, {} teams",
                    subject.name, found.users, found.teams
                );
                owners.insert(subject.name.clone(), found);
            }
            None => eprintln!("check-owners: {}: no owner data", subject.name),
        }
    }
    let findings = xtask::owners::decide(&subjects, &owners, &exceptions);
    if findings.is_empty() {
        eprintln!(
            "check-owners: {} crates obey the owner rule of DEP-1",
            subjects.len()
        );
        return ExitCode::SUCCESS;
    }
    for finding in &findings {
        eprintln!("check-owners: {finding:?}");
    }
    ExitCode::FAILURE
}

/// Gets the owners of a crate from crates.io with `curl`.
/// The allowlist of DEP-1 has no HTTP client crate for the tool zone. Thus xtask starts curl.
fn fetch_owners(name: &str) -> Option<xtask::owners::Owners> {
    let url = format!("https://crates.io/api/v1/crates/{name}/owners");
    let output = Command::new("curl")
        .args(["--silent", "--show-error", "--fail", "--max-time", "30"])
        .args(["--retry", "3", "--user-agent", USER_AGENT])
        .arg(url)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let response = serde_json::from_slice(&output.stdout).ok()?;
    xtask::owners::parse_owners(&response)
}

/// Runs `cargo metadata` on the workspace and examines its output.
/// The resolve graph has all features, thus it also has each optional dependency.
fn check_graph() -> ExitCode {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../Cargo.toml");
    let output = Command::new(cargo)
        .args(["metadata", "--format-version", "1", "--all-features"])
        .arg("--manifest-path")
        .arg(manifest)
        .output();
    let output = match output {
        Ok(output) if output.status.success() => output,
        Ok(output) => {
            eprintln!(
                "check-graph: cargo metadata failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            return ExitCode::FAILURE;
        }
        Err(error) => {
            eprintln!("check-graph: cargo metadata did not start: {error}");
            return ExitCode::FAILURE;
        }
    };
    let metadata = match serde_json::from_slice(&output.stdout) {
        Ok(metadata) => metadata,
        Err(error) => {
            eprintln!("check-graph: cannot parse the output of cargo metadata: {error}");
            return ExitCode::FAILURE;
        }
    };
    let violations = xtask::graph::check(&metadata);
    if violations.is_empty() {
        eprintln!("check-graph: the dependency graph obeys WS-1 and WS-2");
        return ExitCode::SUCCESS;
    }
    for violation in &violations {
        eprintln!("check-graph: {violation:?}");
    }
    ExitCode::FAILURE
}
