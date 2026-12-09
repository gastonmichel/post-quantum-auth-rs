//! `cargo xtask`: the CI entry points of the pqauth workspace.
//!
//! Commands:
//!
//! - `check-graph`: examines the dependency graph of the workspace (WS-2).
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
    if std::env::args().nth(1).as_deref() == Some("check-graph") {
        check_graph()
    } else {
        eprintln!("usage: cargo xtask check-graph");
        ExitCode::FAILURE
    }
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
