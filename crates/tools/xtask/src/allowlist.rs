//! The allowlist check of DEP-1.
//!
//! The check reads the output of `cargo metadata --format-version 1 --no-deps`. It examines
//! only the dependencies that a workspace crate names. A transitive crate has no row.

use serde_json::Value;
use std::collections::BTreeSet;

/// The two lists of `supply-chain/allowlist.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lists {
    /// The crates that a published crate can name for its build (DEP-1).
    pub build: BTreeSet<String>,
    /// The crates that only the tests and the tools can name (QA-13).
    pub tests: BTreeSet<String>,
}

/// A dependency that does not obey DEP-1 or QA-13.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Violation {
    /// A crate names a dependency for its build, and the allowlist does not have it.
    NotOnAllowlist {
        /// The workspace crate that names the dependency.
        from: String,
        /// The dependency.
        to: String,
    },
    /// A crate names `once_cell` or `lazy_static`. `std::sync::LazyLock` does the same work.
    Banned {
        /// The workspace crate that names the dependency.
        from: String,
        /// The dependency.
        to: String,
    },
    /// A dev-dependency, or a dependency of a tool crate, is not on a list (QA-13).
    NotOnTestList {
        /// The workspace crate that names the dependency.
        from: String,
        /// The dependency.
        to: String,
    },
}

/// The crates that no workspace crate can name (DEP-1). The tree of a dependency can
/// contain them.
const BANNED: [&str; 2] = ["once_cell", "lazy_static"];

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

/// Reads the two lists of `supply-chain/allowlist.json`.
///
/// # Errors
///
/// Returns a message if the file has no `allowlist` list or no `tests` list, or if a row
/// has no `crate` name.
pub fn parse(file: &Value) -> Result<Lists, String> {
    let names = |key: &str| -> Result<BTreeSet<String>, String> {
        file.get(key)
            .and_then(Value::as_array)
            .ok_or(format!("the file has no \"{key}\" list"))?
            .iter()
            .map(|row| {
                row.get("crate")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .ok_or(format!("a row of \"{key}\" has no \"crate\" name"))
            })
            .collect()
    };
    Ok(Lists {
        build: names("allowlist")?,
        tests: names("tests")?,
    })
}

/// Examines each dependency that a workspace crate names, and returns each violation.
#[must_use]
pub fn check(metadata: &Value, lists: &Lists) -> Vec<Violation> {
    let members: Vec<&str> = list(metadata, "workspace_members")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let mut violations = Vec::new();
    for package in list(metadata, "packages")
        .iter()
        .filter(|package| members.contains(&text(package, "id")))
    {
        // A crate that cannot be published (xtask, the fuzz targets) is a tool (QA-13).
        let tool = package.get("publish") == Some(&Value::Array(Vec::new()));
        for dependency in list(package, "dependencies") {
            // A path dependency on a workspace crate has no source. It is always permitted.
            if dependency.get("source").is_none_or(Value::is_null) {
                continue;
            }
            let from = text(package, "name").to_owned();
            let to = text(dependency, "name");
            if BANNED.contains(&to) {
                violations.push(Violation::Banned {
                    from,
                    to: to.to_owned(),
                });
            } else if tool || text(dependency, "kind") == "dev" {
                if !lists.build.contains(to) && !lists.tests.contains(to) {
                    violations.push(Violation::NotOnTestList {
                        from,
                        to: to.to_owned(),
                    });
                }
            } else if !lists.build.contains(to) {
                violations.push(Violation::NotOnAllowlist {
                    from,
                    to: to.to_owned(),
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

    /// One dependency of a fixture crate: the name, and the kind ("dev", "build" or none).
    type Dep<'a> = (&'a str, Option<&'a str>);

    /// Makes a fixture of `cargo metadata`.
    /// A crate is (name, published, dependencies). A crate whose name starts with `pqauth` or
    /// is `xtask` is a workspace member. Each other crate comes from the registry.
    /// A dependency whose name starts with `pqauth` is a path dependency on a workspace crate.
    fn metadata(crates: &[(&str, bool, &[Dep<'_>])]) -> Value {
        let packages: Vec<Value> = crates
            .iter()
            .map(|(name, published, deps)| {
                let dependencies: Vec<Value> = deps
                    .iter()
                    .map(|(dep, kind)| {
                        let source = if dep.starts_with("pqauth") {
                            Value::Null
                        } else {
                            json!("registry+https://github.com/rust-lang/crates.io-index")
                        };
                        json!({ "name": dep, "kind": kind, "source": source })
                    })
                    .collect();
                let publish = if *published { Value::Null } else { json!([]) };
                json!({
                    "name": name,
                    "id": name,
                    "publish": publish,
                    "dependencies": dependencies,
                })
            })
            .collect();
        let members: Vec<&str> = crates
            .iter()
            .map(|(name, _, _)| *name)
            .filter(|name| name.starts_with("pqauth") || *name == "xtask")
            .collect();
        json!({ "packages": packages, "workspace_members": members })
    }

    /// Makes the two lists of the allowlist file.
    fn lists(build: &[&str], tests: &[&str]) -> Lists {
        Lists {
            build: build.iter().map(|name| (*name).to_owned()).collect(),
            tests: tests.iter().map(|name| (*name).to_owned()).collect(),
        }
    }

    #[test]
    fn dep_1_a_named_dependency_on_the_allowlist_passes() {
        let metadata = metadata(&[("pqauth-types", true, &[("uuid", None)])]);
        assert_eq!(check(&metadata, &lists(&["uuid"], &[])), vec![]);
    }

    #[test]
    fn dep_1_a_named_dependency_that_is_not_on_the_allowlist_fails() {
        let metadata = metadata(&[("pqauth-types", true, &[("time", Some("build"))])]);
        assert_eq!(
            check(&metadata, &lists(&["uuid"], &[])),
            vec![Violation::NotOnAllowlist {
                from: "pqauth-types".into(),
                to: "time".into(),
            }]
        );
    }

    #[test]
    fn dep_1_a_dependency_on_a_workspace_crate_is_always_permitted() {
        let metadata = metadata(&[("pqauth-jose", true, &[("pqauth-crypto", None)])]);
        assert_eq!(check(&metadata, &lists(&[], &[])), vec![]);
    }

    #[test]
    fn dep_1_a_transitive_crate_that_is_not_on_the_allowlist_passes() {
        let metadata = metadata(&[
            ("pqauth-codec", true, &[("url", None)]),
            ("url", true, &[("idna", None)]),
            ("idna", true, &[]),
        ]);
        assert_eq!(check(&metadata, &lists(&["url"], &[])), vec![]);
    }

    #[test]
    fn dep_1_a_dev_dependency_follows_the_test_list() {
        let metadata = metadata(&[(
            "pqauth-types",
            true,
            &[("proptest", Some("dev")), ("insta", Some("dev"))],
        )]);
        assert_eq!(
            check(&metadata, &lists(&[], &["proptest"])),
            vec![Violation::NotOnTestList {
                from: "pqauth-types".into(),
                to: "insta".into(),
            }]
        );
    }

    #[test]
    fn qa_13_a_crate_on_the_allowlist_is_also_permitted_in_the_tests() {
        let metadata = metadata(&[("pqauth-types", true, &[("serde_json", Some("dev"))])]);
        assert_eq!(check(&metadata, &lists(&["serde_json"], &[])), vec![]);
    }

    #[test]
    fn qa_13_a_tool_crate_follows_the_test_list() {
        let metadata = metadata(&[("xtask", false, &[("libfuzzer-sys", None), ("clap", None)])]);
        assert_eq!(
            check(&metadata, &lists(&[], &["libfuzzer-sys"])),
            vec![Violation::NotOnTestList {
                from: "xtask".into(),
                to: "clap".into(),
            }]
        );
    }

    #[test]
    fn qa_13_a_published_crate_cannot_name_a_test_crate_for_its_build() {
        let metadata = metadata(&[("pqauth-types", true, &[("proptest", None)])]);
        assert_eq!(
            check(&metadata, &lists(&[], &["proptest"])),
            vec![Violation::NotOnAllowlist {
                from: "pqauth-types".into(),
                to: "proptest".into(),
            }]
        );
    }

    #[test]
    fn dep_1_a_direct_once_cell_or_lazy_static_fails_also_on_a_list() {
        let metadata = metadata(&[
            ("pqauth-types", true, &[("once_cell", None)]),
            ("xtask", false, &[("lazy_static", Some("dev"))]),
        ]);
        let lists = lists(&["once_cell", "lazy_static"], &["once_cell", "lazy_static"]);
        assert_eq!(
            check(&metadata, &lists),
            vec![
                Violation::Banned {
                    from: "pqauth-types".into(),
                    to: "once_cell".into(),
                },
                Violation::Banned {
                    from: "xtask".into(),
                    to: "lazy_static".into(),
                },
            ]
        );
    }

    #[test]
    fn dep_1_the_allowlist_file_gives_the_two_lists() {
        let file = json!({
            "allowlist": [{ "crate": "uuid" }, { "crate": "base64ct", "spec": "missing" }],
            "tests": [{ "crate": "libfuzzer-sys" }],
        });
        assert_eq!(
            parse(&file),
            Ok(lists(&["uuid", "base64ct"], &["libfuzzer-sys"]))
        );
    }

    #[test]
    fn dep_1_an_allowlist_file_without_a_list_or_a_crate_name_is_an_error() {
        assert!(parse(&json!({ "allowlist": [] })).is_err());
        assert!(parse(&json!({ "allowlist": [{ "name": "uuid" }], "tests": [] })).is_err());
    }
}
