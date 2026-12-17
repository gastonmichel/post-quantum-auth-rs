//! `cargo xtask`: the CI entry points of the pqauth workspace.
//!
//! Commands:
//!
//! - `check-graph`: examines the dependency graph of the workspace (WS-2, STO-2).
//! - `check-allowlist`: each dependency that a workspace crate names is on the allowlist (DEP-1).
//! - `check-records`: each Agreed decision record has a test with its name (QA-15).
//! - `check-routes`: the spec and the code have the same routes (QA-15).
//! - `test` and `db prepare`: start the Postgres server of the tests (QA-16, STO-18).
//! - `check-store-package`: builds an application from the packed store crate (QA-12).
//! - `test-workers`: runs the tests of the Cloudflare code in the local Workers runtime (QA-16).
//!   With `--remote`, a person runs them on the real service. CI must never use this option.
//! - `conformance`: runs the `OpenID` conformance suite against the test provider application
//!   (QA-5, QA-16).
//! - `openapi`: writes `openapi.json` again from the route table (API-10).
//! - `client`: writes `clients/ts/src/generated.ts` again from the route table (API-11).

mod client_command;
mod conformance_command;
mod openapi_command;
mod postgres_commands;
mod records_command;
mod routes_command;
mod store_package_command;
mod workers_command;

use std::path::Path;
use std::process::{Command, ExitCode};

fn main() -> ExitCode {
    if let Some(code) = records_command::dispatch() {
        return code;
    }
    if let Some(code) = routes_command::dispatch() {
        return code;
    }
    if let Some(code) = postgres_commands::dispatch() {
        return code;
    }
    if let Some(code) = store_package_command::dispatch() {
        return code;
    }
    if let Some(code) = workers_command::dispatch() {
        return code;
    }
    if let Some(code) = conformance_command::dispatch() {
        return code;
    }
    if let Some(code) = openapi_command::dispatch() {
        return code;
    }
    if let Some(code) = client_command::dispatch() {
        return code;
    }
    match std::env::args().nth(1).as_deref() {
        Some("check-graph") => check_graph(),
        Some("check-allowlist") => check_allowlist(),
        _ => {
            eprintln!("usage: cargo xtask check-graph | check-allowlist");
            ExitCode::FAILURE
        }
    }
}

/// The allowlist of DEP-1, relative to the workspace root.
const ALLOWLIST: &str = "supply-chain/allowlist.json";

/// The manifests that the allowlist check examines: the workspace and the fuzz workspace.
const MANIFESTS: [&str; 2] = ["Cargo.toml", "fuzz/Cargo.toml"];

/// Applies the allowlist of DEP-1 to the dependencies that each workspace crate names.
/// The decision is in `xtask::allowlist`. This function only reads the files.
fn check_allowlist() -> ExitCode {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let file = std::fs::read(root.join(ALLOWLIST))
        .map_err(|error| error.to_string())
        .and_then(|bytes| serde_json::from_slice(&bytes).map_err(|error| error.to_string()))
        .and_then(|file| xtask::allowlist::parse(&file));
    let lists = match file {
        Ok(lists) => lists,
        Err(error) => {
            eprintln!("check-allowlist: cannot read {ALLOWLIST}: {error}");
            return ExitCode::FAILURE;
        }
    };
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut violations = Vec::new();
    for manifest in MANIFESTS {
        let output = Command::new(&cargo)
            .args(["metadata", "--format-version", "1", "--no-deps", "--locked"])
            .arg("--manifest-path")
            .arg(root.join(manifest))
            .output();
        let metadata = match output {
            Ok(output) if output.status.success() => serde_json::from_slice(&output.stdout),
            Ok(output) => {
                eprintln!(
                    "check-allowlist: cargo metadata failed for {manifest}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                return ExitCode::FAILURE;
            }
            Err(error) => {
                eprintln!("check-allowlist: cargo metadata did not start: {error}");
                return ExitCode::FAILURE;
            }
        };
        let Ok(metadata) = metadata else {
            eprintln!("check-allowlist: cannot parse the output of cargo metadata for {manifest}");
            return ExitCode::FAILURE;
        };
        violations.extend(xtask::allowlist::check(&metadata, &lists));
    }
    if violations.is_empty() {
        eprintln!("check-allowlist: each named dependency is on the allowlist (DEP-1, QA-13)");
        return ExitCode::SUCCESS;
    }
    for violation in &violations {
        eprintln!("check-allowlist: {violation:?}");
    }
    ExitCode::FAILURE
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
    let mut violations = xtask::graph::check(&metadata);
    violations.extend(xtask::graph::store_features(&metadata));
    violations.extend(xtask::graph::facade_features(&metadata));
    violations.extend(xtask::graph::password_code(&metadata));
    violations.extend(xtask::graph::testkit_dependencies(&metadata));
    if violations.is_empty() {
        eprintln!("check-graph: the dependency graph obeys WS-1, WS-2, WS-3 and STO-2");
        return ExitCode::SUCCESS;
    }
    for violation in &violations {
        eprintln!("check-graph: {violation:?}");
    }
    ExitCode::FAILURE
}
