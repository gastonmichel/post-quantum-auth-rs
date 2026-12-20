//! The store crates have the SQL of exactly the enabled facade features (WS-3, STO-2).
//!
//! The test asks cargo for the features of the store crate in the build of an application
//! that depends only on the facade. A test of the facade cannot examine this, because cargo
//! unifies the features of one build.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

/// The facade features that enable one feature crate.
const FEATURES: [&str; 9] = [
    "credentials",
    "passwordless",
    "two-factor",
    "oauth-client",
    "tokens",
    "api-keys",
    "organizations",
    "admin",
    "oauth-provider",
];

/// Gives the cargo features of `pqauth-store-{store}` when the facade has `features`. The
/// command uses only the local files (`--offline`).
fn store_features(store: &str, features: &str) -> BTreeSet<String> {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let output = Command::new(env!("CARGO"))
        .current_dir(workspace)
        .args(["tree", "--package", "pqauth", "--features", features])
        .args(["--edges", "normal", "--prefix", "none"])
        .args(["--format", "{p}|{f}", "--locked", "--offline"])
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let package = format!("pqauth-store-{store} ");
    let line = text
        .lines()
        .find(|line| line.starts_with(&package))
        .unwrap();
    line.rsplit_once('|')
        .unwrap()
        .1
        .trim_end_matches(" (*)")
        .split(',')
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect()
}

#[test]
fn ws_3_sto_2_the_store_has_the_sql_of_exactly_the_enabled_facade_features() {
    for store in ["postgres", "sqlite", "d1"] {
        for set in 0..1_u16 << FEATURES.len() {
            let enabled: BTreeSet<String> = FEATURES
                .iter()
                .enumerate()
                .filter(|(bit, _)| set >> bit & 1 == 1)
                .map(|(_, name)| (*name).to_owned())
                .collect();
            let mut features: Vec<&str> = enabled.iter().map(String::as_str).collect();
            features.push(store);
            let features = features.join(",");
            assert_eq!(store_features(store, &features), enabled, "{features}");
        }
    }
}
