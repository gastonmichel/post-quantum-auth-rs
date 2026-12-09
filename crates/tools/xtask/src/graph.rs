//! The dependency graph check of WS-2.
//!
//! The check reads the output of `cargo metadata --format-version 1`.

use serde_json::Value;

/// A rule of WS-1 or WS-2 that the workspace does not obey.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Violation {
    /// A crate depends on a crate in a higher tier (WS-2).
    HigherTier {
        /// The crate that has the dependency.
        from: String,
        /// The crate in the higher tier.
        to: String,
    },
    /// A workspace crate is not in a folder of a tier (WS-1).
    NoTier {
        /// The name of the crate.
        name: String,
        /// The folder of the crate, relative to the workspace root.
        folder: String,
    },
}

/// A tier of WS-1. The sequence goes from the lowest tier to the highest tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Tier {
    Foundation,
    Kernel,
    Interop,
    Features,
    RuntimeStorageSignersMail,
    Adapters,
    Facade,
}

/// The place of a workspace crate in the folders of WS-1.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Place {
    /// A crate in a tier, with the name of its own folder.
    Tier(Tier, String),
    /// A tool crate that is not in a tier, for example `xtask`.
    Tool,
    /// A crate in a folder that WS-1 does not give.
    Unknown,
}

/// Finds the place of a crate from its folder, relative to the workspace root.
fn place(folder: &str) -> Place {
    let parts: Vec<&str> = folder.split('/').collect();
    let tier = match parts.as_slice() {
        ["crates", "pqauth"] | ["crates", "tools", "cli" | "testkit"] => Tier::Facade,
        ["crates", "tools", "xtask"] => return Place::Tool,
        ["crates", group, _] => match *group {
            "foundation" => Tier::Foundation,
            "kernel" => Tier::Kernel,
            "interop" => Tier::Interop,
            "features" => Tier::Features,
            "storage" | "runtime" | "signers" | "mail" => Tier::RuntimeStorageSignersMail,
            "adapters" | "integrations" => Tier::Adapters,
            _ => return Place::Unknown,
        },
        _ => return Place::Unknown,
    };
    let own = parts.last().copied().unwrap_or_default();
    Place::Tier(tier, own.to_owned())
}

/// A workspace crate, as the check sees it.
struct Member<'a> {
    name: &'a str,
    folder: String,
    place: Place,
    package: &'a Value,
}

/// Returns the string at `key`, or an empty string.
fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or_default()
}

/// Returns the array at `key`, or an empty slice.
fn list<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value
        .get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// Finds the workspace crates in the output of `cargo metadata`.
fn members(metadata: &Value) -> Vec<Member<'_>> {
    let root = text(metadata, "workspace_root");
    let ids: Vec<&str> = list(metadata, "workspace_members")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    list(metadata, "packages")
        .iter()
        .filter(|package| ids.contains(&text(package, "id")))
        .map(|package| {
            let folder = folder(root, text(package, "manifest_path"));
            Member {
                name: text(package, "name"),
                place: place(&folder),
                folder,
                package,
            }
        })
        .collect()
}

/// Gives the folder of a manifest, relative to the workspace root.
fn folder(root: &str, manifest_path: &str) -> String {
    let relative = manifest_path
        .strip_prefix(root)
        .unwrap_or(manifest_path)
        .trim_start_matches('/');
    relative
        .strip_suffix("Cargo.toml")
        .unwrap_or(relative)
        .trim_end_matches('/')
        .to_owned()
}

/// Examines the output of `cargo metadata` and returns each violation.
#[must_use]
pub fn check(metadata: &Value) -> Vec<Violation> {
    let members = members(metadata);
    let mut violations = Vec::new();
    for member in &members {
        let from_tier = match &member.place {
            Place::Tier(tier, _) => *tier,
            Place::Tool => continue,
            Place::Unknown => {
                violations.push(Violation::NoTier {
                    name: member.name.to_owned(),
                    folder: member.folder.clone(),
                });
                continue;
            }
        };
        for dependency in list(member.package, "dependencies") {
            if text(dependency, "kind") == "dev" {
                continue;
            }
            let name = text(dependency, "name");
            let Some(target) = members.iter().find(|other| other.name == name) else {
                continue;
            };
            if let Place::Tier(to_tier, _) = &target.place
                && *to_tier > from_tier
            {
                violations.push(Violation::HigherTier {
                    from: member.name.to_owned(),
                    to: name.to_owned(),
                });
            }
        }
    }
    violations
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use serde_json::json;

    /// One dependency of a fixture crate: the name, and the kind ("dev", "build", or none).
    type Dep<'a> = (&'a str, Option<&'a str>);

    /// Makes a fixture of `cargo metadata`. Each crate is (name, folder, dependencies).
    fn metadata(crates: &[(&str, &str, &[Dep<'_>])]) -> Value {
        let packages: Vec<Value> = crates
            .iter()
            .map(|(name, folder, deps)| {
                let deps: Vec<Value> = deps
                    .iter()
                    .map(|(dep, kind)| json!({ "name": dep, "kind": kind }))
                    .collect();
                json!({
                    "name": name,
                    "id": format!("{name} 0.0.0"),
                    "manifest_path": format!("/w/{folder}/Cargo.toml"),
                    "dependencies": deps,
                })
            })
            .collect();
        let members: Vec<String> = crates
            .iter()
            .map(|(name, _, _)| format!("{name} 0.0.0"))
            .collect();
        json!({
            "packages": packages,
            "workspace_members": members,
            "workspace_root": "/w",
            "resolve": { "nodes": [] },
        })
    }

    #[test]
    fn ws_2_a_crate_that_depends_on_a_higher_tier_fails() {
        let metadata = metadata(&[
            (
                "pqauth-core",
                "crates/kernel/core",
                &[("pqauth-credentials", None)],
            ),
            ("pqauth-credentials", "crates/features/credentials", &[]),
        ]);
        let violations = check(&metadata);
        assert_eq!(
            violations,
            vec![Violation::HigherTier {
                from: "pqauth-core".into(),
                to: "pqauth-credentials".into(),
            }]
        );
    }

    #[test]
    fn ws_2_a_build_dependency_on_a_higher_tier_fails() {
        let metadata = metadata(&[
            (
                "pqauth-types",
                "crates/foundation/types",
                &[("pqauth-core", Some("build"))],
            ),
            ("pqauth-core", "crates/kernel/core", &[]),
        ]);
        assert_eq!(
            check(&metadata),
            vec![Violation::HigherTier {
                from: "pqauth-types".into(),
                to: "pqauth-core".into(),
            }]
        );
    }

    #[test]
    fn ws_2_dependencies_on_lower_tiers_and_the_same_tier_pass() {
        let metadata = metadata(&[
            (
                "pqauth-types",
                "crates/foundation/types",
                &[("serde_json", None)],
            ),
            (
                "pqauth-crypto",
                "crates/foundation/crypto",
                &[("pqauth-types", None)],
            ),
            (
                "pqauth-core",
                "crates/kernel/core",
                &[("pqauth-crypto", None)],
            ),
            (
                "pqauth-credentials",
                "crates/features/credentials",
                &[("pqauth-core", None)],
            ),
            (
                "pqauth-store-d1",
                "crates/storage/d1",
                &[("pqauth-credentials", None)],
            ),
            (
                "pqauth-workers",
                "crates/adapters/workers",
                &[("pqauth-store-d1", None)],
            ),
            ("pqauth", "crates/pqauth", &[("pqauth-workers", None)]),
            (
                "pqauth-testkit",
                "crates/tools/testkit",
                &[("pqauth", None)],
            ),
        ]);
        assert_eq!(check(&metadata), vec![]);
    }

    #[test]
    fn ws_2_a_dev_dependency_on_a_higher_tier_passes() {
        let metadata = metadata(&[
            (
                "pqauth-store-d1",
                "crates/storage/d1",
                &[("pqauth-testkit", Some("dev"))],
            ),
            ("pqauth-testkit", "crates/tools/testkit", &[]),
        ]);
        assert_eq!(check(&metadata), vec![]);
    }

    #[test]
    fn ws_1_a_crate_outside_the_tier_folders_fails() {
        let metadata = metadata(&[("pqauth-extra", "crates/extra", &[])]);
        assert_eq!(
            check(&metadata),
            vec![Violation::NoTier {
                name: "pqauth-extra".into(),
                folder: "crates/extra".into(),
            }]
        );
    }
}
