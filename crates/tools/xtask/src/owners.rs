//! The owner check of DEP-1.
//!
//! The check reads the owners of each crate from crates.io. If one person can publish a
//! crate, one person maintains it. This module contains only the decision. It does not use
//! the network.

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// The owners of a crate on crates.io.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owners {
    /// The number of persons that can publish the crate.
    pub users: usize,
    /// The number of teams that can publish the crate.
    pub teams: usize,
}

impl Owners {
    /// Returns true if only one person can publish the crate (DEP-1).
    fn one_person(self) -> bool {
        self.teams == 0 && self.users <= 1
    }
}

/// Reads the owners from the response of `GET /api/v1/crates/{name}/owners` on crates.io.
/// Returns `None` if the response has no list of owners.
#[must_use]
pub fn parse_owners(response: &Value) -> Option<Owners> {
    let list = response.get("users")?.as_array()?;
    let count = |kind: &str| {
        list.iter()
            .filter(|owner| owner.get("kind").and_then(Value::as_str) == Some(kind))
            .count()
    };
    Some(Owners {
        users: count("user"),
        teams: count("team"),
    })
}

/// A crate from crates.io that the owner rule examines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    /// The name of the crate.
    pub name: String,
    /// True if a workspace crate depends on this crate directly.
    pub direct: bool,
}

impl Subject {
    /// Makes a subject for a transitive crate.
    #[must_use]
    pub fn transitive(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            direct: false,
        }
    }

    /// Makes a subject for a direct dependency of a workspace crate.
    #[must_use]
    pub fn direct(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            direct: true,
        }
    }
}

/// A crate that does not obey the owner rule of DEP-1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// The check did not get the owners of the crate from crates.io.
    NoOwnerData {
        /// The name of the crate.
        name: String,
    },
    /// A direct dependency has one owner. DEP-1 permits no exception for it.
    DirectDependency {
        /// The name of the crate.
        name: String,
    },
    /// A transitive crate has one owner and no accepted row in the exceptions table.
    NoException {
        /// The name of the crate.
        name: String,
    },
    /// A transitive crate has one owner, and its row waits for the decision of the maintainer.
    ProposedException {
        /// The name of the crate.
        name: String,
    },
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

/// The frameworks and the SDKs of the second zone (DEP-1). The application already selected
/// such a crate. Thus the owner rule does not examine it or its tree.
pub const FRAMEWORKS: [&str; 3] = ["axum", "actix-web", "worker"];

/// Finds the registry crates that the owner rule examines, in the output of
/// `cargo metadata --format-version 1 --all-features`.
///
/// The walk starts at each workspace crate that can be published. It does not follow a
/// dev-dependency. Thus a crate that only the tests or xtask use is not a subject (QA-13).
/// The result is sorted by name.
#[must_use]
pub fn subjects(metadata: &Value) -> Vec<Subject> {
    let packages: BTreeMap<&str, &Value> = list(metadata, "packages")
        .iter()
        .map(|package| (text(package, "id"), package))
        .collect();
    let edges: BTreeMap<&str, Vec<&str>> =
        list(metadata.get("resolve").unwrap_or(&Value::Null), "nodes")
            .iter()
            .map(|node| {
                let linked = list(node, "deps")
                    .iter()
                    .filter(|dep| {
                        list(dep, "dep_kinds")
                            .iter()
                            .any(|kind| text(kind, "kind") != "dev")
                    })
                    .map(|dep| text(dep, "pkg"))
                    .collect();
                (text(node, "id"), linked)
            })
            .collect();
    let is_member = |id: &str| packages.get(id).is_some_and(|p| p["source"].is_null());
    let published = |id: &&str| {
        packages
            .get(id)
            .is_some_and(|p| p.get("publish") != Some(&Value::Array(Vec::new())))
    };
    let mut found: BTreeMap<&str, bool> = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut stack: Vec<&str> = list(metadata, "workspace_members")
        .iter()
        .filter_map(Value::as_str)
        .filter(published)
        .collect();
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        for next in edges.get(id).into_iter().flatten() {
            let name = packages.get(next).map_or("", |p| text(p, "name"));
            if FRAMEWORKS.contains(&name) {
                continue;
            }
            if !is_member(next) {
                *found.entry(name).or_default() |= is_member(id);
            }
            stack.push(next);
        }
    }
    found
        .into_iter()
        .map(|(name, direct)| Subject {
            name: name.to_owned(),
            direct,
        })
        .collect()
}

/// Applies the owner rule to each subject and returns each finding.
#[must_use]
pub fn decide(
    subjects: &[Subject],
    owners: &BTreeMap<String, Owners>,
    exceptions: &[Exception],
) -> Vec<Finding> {
    let status = |name: &str| {
        exceptions
            .iter()
            .find(|row| row.name == name)
            .map(|row| row.status)
    };
    subjects
        .iter()
        .filter_map(|subject| {
            let name = subject.name.clone();
            match owners.get(&subject.name) {
                None => return Some(Finding::NoOwnerData { name }),
                Some(owners) if !owners.one_person() => return None,
                Some(_) => {}
            }
            if subject.direct {
                return Some(Finding::DirectDependency { name });
            }
            match status(&subject.name) {
                Some(Status::Accepted) => None,
                Some(Status::Proposed) => Some(Finding::ProposedException { name }),
                None => Some(Finding::NoException { name }),
            }
        })
        .collect()
}

/// A row of the exceptions table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exception {
    /// The name of the crate.
    pub name: String,
    /// The decision of the maintainer about the row.
    pub status: Status,
}

/// The decision of the maintainer about a row of the exceptions table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// The maintainer accepted the row (DEP-1).
    Accepted,
    /// The row waits for the decision of the maintainer. It is not an exception.
    Proposed,
}

/// Reads the rows of the exceptions file.
///
/// # Errors
///
/// Returns a message if a row has no crate name, if its status is not `accepted` or
/// `proposed`, or if an accepted row has no decision date (DEP-1).
pub fn parse_exceptions(file: &Value) -> Result<Vec<Exception>, String> {
    let rows = file
        .get("exceptions")
        .and_then(Value::as_array)
        .ok_or("the file has no \"exceptions\" list")?;
    rows.iter()
        .map(|row| {
            let field = |key: &str| row.get(key).and_then(Value::as_str);
            let name = field("crate").ok_or("a row has no \"crate\" name")?;
            let status = match field("status") {
                Some("accepted") if field("decided").is_some() => Status::Accepted,
                Some("accepted") => return Err(format!("the accepted row {name} has no date")),
                Some("proposed") => Status::Proposed,
                _ => return Err(format!("the row {name} has an unknown status")),
            };
            Ok(Exception {
                name: name.to_owned(),
                status,
            })
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use serde_json::json;

    fn one_person() -> Owners {
        Owners { users: 1, teams: 0 }
    }

    #[test]
    fn dep_1_a_transitive_crate_with_one_owner_and_no_row_fails() {
        let subjects = [Subject::transitive("itoa")];
        let owners = [("itoa".to_owned(), one_person())].into();
        assert_eq!(
            decide(&subjects, &owners, &[]),
            vec![Finding::NoException {
                name: "itoa".into()
            }]
        );
    }

    #[test]
    fn dep_1_a_transitive_crate_with_an_accepted_row_passes() {
        let subjects = [Subject::transitive("itoa")];
        let owners = [("itoa".to_owned(), one_person())].into();
        let exceptions = [Exception {
            name: "itoa".into(),
            status: Status::Accepted,
        }];
        assert_eq!(decide(&subjects, &owners, &exceptions), vec![]);
    }

    #[test]
    fn dep_1_a_proposed_row_is_not_an_exception() {
        let subjects = [Subject::transitive("itoa")];
        let owners = [("itoa".to_owned(), one_person())].into();
        let exceptions = [Exception {
            name: "itoa".into(),
            status: Status::Proposed,
        }];
        assert_eq!(
            decide(&subjects, &owners, &exceptions),
            vec![Finding::ProposedException {
                name: "itoa".into()
            }]
        );
    }

    #[test]
    fn dep_1_a_direct_dependency_with_one_owner_fails_also_with_an_accepted_row() {
        let subjects = [Subject::direct("uuid")];
        let owners = [("uuid".to_owned(), one_person())].into();
        let exceptions = [Exception {
            name: "uuid".into(),
            status: Status::Accepted,
        }];
        assert_eq!(
            decide(&subjects, &owners, &exceptions),
            vec![Finding::DirectDependency {
                name: "uuid".into()
            }]
        );
    }

    #[test]
    fn dep_1_a_crate_without_owner_data_fails() {
        let subjects = [Subject::transitive("itoa")];
        assert_eq!(
            decide(&subjects, &BTreeMap::new(), &[]),
            vec![Finding::NoOwnerData {
                name: "itoa".into()
            }]
        );
    }

    #[test]
    fn dep_1_a_team_on_crates_io_is_a_group_of_owners() {
        let response = json!({ "users": [
            { "id": 1, "login": "person-a", "kind": "user" },
            { "id": 2, "login": "github:org:publish", "kind": "team" },
        ]});
        let owners = parse_owners(&response).unwrap();
        assert_eq!(owners, Owners { users: 1, teams: 1 });
        let subjects = [Subject::direct("serde")];
        let owners = [("serde".to_owned(), owners)].into();
        assert_eq!(decide(&subjects, &owners, &[]), vec![]);
    }

    #[test]
    fn dep_1_a_response_without_a_list_of_owners_gives_no_owner_data() {
        let response = json!({ "errors": [{ "detail": "Not Found" }] });
        assert_eq!(parse_owners(&response), None);
    }

    #[test]
    fn dep_1_the_exceptions_file_gives_the_status_of_each_row() {
        let file = json!({ "exceptions": [
            { "crate": "itoa", "status": "accepted", "decided": "2026-12-10" },
            { "crate": "memchr", "status": "proposed", "decided": null },
        ]});
        assert_eq!(
            parse_exceptions(&file),
            Ok(vec![
                Exception {
                    name: "itoa".into(),
                    status: Status::Accepted,
                },
                Exception {
                    name: "memchr".into(),
                    status: Status::Proposed,
                },
            ])
        );
    }

    #[test]
    fn dep_1_an_accepted_row_without_a_decision_date_is_an_error() {
        let file = json!({ "exceptions": [{ "crate": "itoa", "status": "accepted" }] });
        assert!(parse_exceptions(&file).is_err());
    }

    #[test]
    fn dep_1_a_row_with_an_unknown_status_is_an_error() {
        let file = json!({ "exceptions": [{ "crate": "itoa", "status": "maybe" }] });
        assert!(parse_exceptions(&file).is_err());
    }

    /// Makes a fixture of `cargo metadata`.
    /// A member is (name, published). An edge is (from, to, kind), and the kind is "dev",
    /// "build" or none.
    fn metadata(
        members: &[(&str, bool)],
        registry: &[&str],
        edges: &[(&str, &str, Option<&str>)],
    ) -> Value {
        let id = |name: &str| format!("{name} 0.0.0");
        let mut packages: Vec<Value> = members
            .iter()
            .map(|(name, published)| {
                let publish = if *published { Value::Null } else { json!([]) };
                json!({ "name": name, "id": id(name), "source": null, "publish": publish })
            })
            .collect();
        packages.extend(registry.iter().map(|name| {
            json!({
                "name": name,
                "id": id(name),
                "source": "registry+https://github.com/rust-lang/crates.io-index",
                "publish": null,
            })
        }));
        let nodes: Vec<Value> = members
            .iter()
            .map(|(name, _)| *name)
            .chain(registry.iter().copied())
            .map(|name| {
                let deps: Vec<Value> = edges
                    .iter()
                    .filter(|(from, _, _)| *from == name)
                    .map(|(_, to, kind)| {
                        json!({ "pkg": id(to), "dep_kinds": [{ "kind": kind, "target": null }] })
                    })
                    .collect();
                json!({ "id": id(name), "deps": deps })
            })
            .collect();
        let workspace: Vec<String> = members.iter().map(|(name, _)| id(name)).collect();
        json!({
            "packages": packages,
            "workspace_members": workspace,
            "resolve": { "nodes": nodes },
        })
    }

    #[test]
    fn dep_1_each_registry_crate_that_a_published_crate_links_is_a_subject() {
        let metadata = metadata(
            &[("pqauth", true), ("pqauth-types", true)],
            &["chrono", "num-traits", "autocfg"],
            &[
                ("pqauth", "pqauth-types", None),
                ("pqauth-types", "chrono", None),
                ("chrono", "num-traits", None),
                ("num-traits", "autocfg", Some("build")),
            ],
        );
        assert_eq!(
            subjects(&metadata),
            vec![
                Subject::transitive("autocfg"),
                Subject::direct("chrono"),
                Subject::transitive("num-traits"),
            ]
        );
    }

    #[test]
    fn qa_13_a_crate_that_only_xtask_or_a_test_uses_is_not_a_subject() {
        let metadata = metadata(
            &[("xtask", false), ("pqauth-types", true)],
            &["serde_json", "proptest"],
            &[
                ("xtask", "serde_json", None),
                ("pqauth-types", "proptest", Some("dev")),
            ],
        );
        assert_eq!(subjects(&metadata), vec![]);
    }

    #[test]
    fn dep_1_the_tree_of_a_framework_is_not_a_subject() {
        let metadata = metadata(
            &[("pqauth-axum", true)],
            &["axum", "tower", "http"],
            &[
                ("pqauth-axum", "axum", None),
                ("pqauth-axum", "http", None),
                ("axum", "tower", None),
                ("axum", "http", None),
            ],
        );
        assert_eq!(subjects(&metadata), vec![Subject::direct("http")]);
    }
}
