//! The dependency graph check of WS-2.
//!
//! The check reads the output of `cargo metadata --format-version 1`.

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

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
    /// A feature crate depends on a different feature crate, and WS-2 does not permit the pair.
    FeaturePair {
        /// The feature crate that has the dependency.
        from: String,
        /// The different feature crate.
        to: String,
    },
    /// A crate outside `crates/interop/` links a classical primitive (WS-2, DEP-3).
    ClassicalPrimitive {
        /// The crate that links the primitive.
        from: String,
        /// The crate of the classical primitive.
        primitive: String,
    },
    /// A store crate has a dependency on a feature crate that a cargo feature of the
    /// same name does not gate, or that is on by default (STO-2, WS-3).
    StoreFeature {
        /// The store crate.
        from: String,
        /// The feature crate.
        to: String,
    },
    /// The facade has a default feature (WS-3).
    FacadeDefault,
    /// A facade feature enables a feature crate, but it does not enable the cargo feature
    /// of the same name in a store crate with a weak dependency feature (WS-3, STO-2).
    FacadeStoreFeature {
        /// The facade feature.
        feature: String,
        /// The store crate.
        store: String,
    },
    /// A facade feature activates a store crate, but it is not the store feature of that
    /// crate (WS-3). Only the application selects a store.
    FacadeActivatesStore {
        /// The facade feature.
        feature: String,
        /// The store crate.
        store: String,
    },
    /// No store feature activates the store crate. The store feature of
    /// `pqauth-store-NAME` is `NAME` (WS-3).
    FacadeNoStoreFeature {
        /// The store crate.
        store: String,
    },
    /// The facade has a store crate as a dependency that is not optional (WS-3).
    FacadeStoreNotOptional {
        /// The store crate.
        store: String,
    },
    /// A facade feature enables the SQL of the feature `sql` in a store crate, but the
    /// facade feature does not enable the feature crate `sql` (WS-3, STO-2). An empty
    /// `feature` is the dependency entry of the store crate.
    FacadeStoreSql {
        /// The facade feature.
        feature: String,
        /// The store crate.
        store: String,
        /// The cargo feature of the store crate.
        sql: String,
    },
    /// The normal dependency tree of a crate alone contains the password hash crate, but
    /// it does not contain `pqauth-credentials` (WS-3).
    PasswordCode {
        /// The workspace crate.
        from: String,
    },
    /// A workspace crate has `pqauth-testkit` as a normal or a build dependency (WS-3).
    TestkitDependency {
        /// The workspace crate.
        from: String,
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

/// The permitted edges from one feature crate to a different feature crate (WS-2).
/// Each item is a pair of folder names in `crates/features/`.
const FEATURE_PAIRS: [(&str, &str); 7] = [
    ("organizations", "access"),
    ("admin", "access"),
    ("oauth-provider", "tokens"),
    ("api-keys", "access"),
    ("scim", "organizations"),
    ("sso", "oauth-client"),
    ("sso", "organizations"),
];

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
        [
            "crates",
            "tools",
            "xtask" | "worker-tests" | "conformance-provider",
        ] => return Place::Tool,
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
/// The result uses `/` as the separator, also for a Windows path.
fn folder(root: &str, manifest_path: &str) -> String {
    let root = root.replace('\\', "/");
    let manifest_path = manifest_path.replace('\\', "/");
    let relative = manifest_path
        .strip_prefix(root.as_str())
        .unwrap_or(&manifest_path)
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
        let (from_tier, from_folder) = match &member.place {
            Place::Tier(tier, own) => (*tier, own),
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
            let Place::Tier(to_tier, to_folder) = &target.place else {
                continue;
            };
            let from = member.name.to_owned();
            let to = name.to_owned();
            if *to_tier > from_tier {
                violations.push(Violation::HigherTier { from, to });
            } else if from_tier == Tier::Features
                && *to_tier == Tier::Features
                && from_folder != to_folder
                && !FEATURE_PAIRS.contains(&(from_folder.as_str(), to_folder.as_str()))
            {
                violations.push(Violation::FeaturePair { from, to });
            }
        }
    }
    violations.extend(quarantine(metadata, &members));
    violations
}

/// Examines the dependencies of each store crate on a feature crate (STO-2, WS-3).
///
/// Each dependency of a store crate on a feature crate must be optional. A cargo feature
/// with the folder name of the feature crate enables it, and the default features do not
/// enable that cargo feature or the dependency, at any level. Thus a store crate with the cargo feature off has no
/// dependency on the feature crate.
#[must_use]
pub fn store_features(metadata: &Value) -> Vec<Violation> {
    let members = members(metadata);
    let mut violations = Vec::new();
    for member in &members {
        if !member.folder.starts_with("crates/storage/") {
            continue;
        }
        let features = member.package.get("features").unwrap_or(&Value::Null);
        for dependency in list(member.package, "dependencies") {
            if text(dependency, "kind") == "dev" {
                continue;
            }
            let name = text(dependency, "name");
            let Some(Place::Tier(Tier::Features, feature)) = members
                .iter()
                .find(|other| other.name == name)
                .map(|other| &other.place)
            else {
                continue;
            };
            let optional = dependency.get("optional").and_then(Value::as_bool) == Some(true);
            let gated = list(features, feature)
                .iter()
                .any(|item| item.as_str() == Some(&format!("dep:{name}")));
            let on_by_default = default_enables(features, feature, name);
            if !optional || !gated || on_by_default {
                violations.push(Violation::StoreFeature {
                    from: member.name.to_owned(),
                    to: name.to_owned(),
                });
            }
        }
    }
    violations
}

/// Gives `true` if the default features enable the cargo feature `feature` or the
/// dependency `dependency` (STO-2, WS-3).
///
/// The walk follows each feature that `default` enables, through each level. A `dep:`
/// entry and a `crate/feature` entry enable the dependency. A weak `crate?/feature`
/// entry does not enable it.
fn default_enables(features: &Value, feature: &str, dependency: &str) -> bool {
    let mut seen = BTreeSet::new();
    let mut stack = vec!["default"];
    while let Some(next) = stack.pop() {
        if next == feature {
            return true;
        }
        if !seen.insert(next) {
            continue;
        }
        for item in list(features, next).iter().filter_map(Value::as_str) {
            let enabled = item
                .strip_prefix("dep:")
                .or_else(|| item.split_once('/').map(|(name, _)| name));
            if enabled == Some(dependency) {
                return true;
            }
            if let Some((name, _)) = item.split_once('/') {
                // A `crate/feature` entry also enables the feature with the name `crate`.
                if !name.ends_with('?') {
                    stack.push(name);
                }
            } else if !item.starts_with("dep:") {
                stack.push(item);
            }
        }
    }
    false
}

/// Examines the cargo features of the facade (WS-3, STO-2).
///
/// The facade has no default feature. Each facade feature that enables a feature crate
/// also has the weak entry `store?/feature` for each store crate of the facade. Thus the
/// store has the SQL of each enabled feature.
///
/// The facade enables no store itself. Each store dependency is optional. The check
/// follows the local feature graph of each facade feature to its end. Only the store
/// feature `NAME` can activate the store crate `pqauth-store-NAME`, and it activates
/// no other store crate.
#[must_use]
pub fn facade_features(metadata: &Value) -> Vec<Violation> {
    let members = members(metadata);
    let mut violations = Vec::new();
    let Some(facade) = members
        .iter()
        .find(|member| member.folder == "crates/pqauth")
    else {
        return violations;
    };
    let features = facade.package.get("features").unwrap_or(&Value::Null);
    if !list(features, "default").is_empty() {
        violations.push(Violation::FacadeDefault);
    }
    let place_of = |name: &str| {
        members
            .iter()
            .find(|other| other.name == name)
            .map(|other| (&other.place, other.folder.as_str()))
    };
    let stores: Vec<&str> = list(facade.package, "dependencies")
        .iter()
        .filter(|dependency| text(dependency, "kind") != "dev")
        .map(|dependency| text(dependency, "name"))
        .filter(|name| {
            place_of(name).is_some_and(|(_, folder)| folder.starts_with("crates/storage/"))
        })
        .collect();
    violations.extend(store_dependencies(facade.package, &stores));
    let Some(table) = features.as_object() else {
        return violations;
    };
    let enables_feature_crate = |feature: &str| {
        list(features, feature)
            .iter()
            .filter_map(Value::as_str)
            .any(|item| {
                item.strip_prefix("dep:")
                    .and_then(place_of)
                    .is_some_and(|(place, _)| matches!(place, Place::Tier(Tier::Features, _)))
            })
    };
    for feature in table.keys() {
        let (reached, dependencies) = walk(features, feature);
        for store in dependencies {
            if stores.contains(&store) && store_feature(store) != feature {
                violations.push(Violation::FacadeActivatesStore {
                    feature: feature.clone(),
                    store: store.to_owned(),
                });
            }
        }
        // The SQL of a feature comes only with the facade feature of the same name.
        for local in &reached {
            for item in list(features, local).iter().filter_map(Value::as_str) {
                let Some((name, sql)) = item.split_once('/') else {
                    continue;
                };
                let store = name.trim_end_matches('?');
                if stores.contains(&store) && !(reached.contains(sql) && enables_feature_crate(sql))
                {
                    violations.push(Violation::FacadeStoreSql {
                        feature: feature.clone(),
                        store: store.to_owned(),
                        sql: sql.to_owned(),
                    });
                }
            }
        }
        let items: Vec<&str> = list(features, feature)
            .iter()
            .filter_map(Value::as_str)
            .collect();
        if !enables_feature_crate(feature) {
            continue;
        }
        for store in &stores {
            let weak = format!("{store}?/{feature}");
            if !items.contains(&weak.as_str())
                || items.contains(&format!("{store}/{feature}").as_str())
            {
                violations.push(Violation::FacadeStoreFeature {
                    feature: feature.clone(),
                    store: (*store).to_owned(),
                });
            }
        }
    }
    for store in &stores {
        if !walk(features, store_feature(store)).1.contains(store) {
            violations.push(Violation::FacadeNoStoreFeature {
                store: (*store).to_owned(),
            });
        }
    }
    violations
}

/// Examines the store dependencies of the facade (WS-3, STO-2).
///
/// Each store dependency is optional, and its entry enables no cargo feature of the
/// store crate. Thus only a facade feature enables the SQL of a feature.
fn store_dependencies(facade: &Value, stores: &[&str]) -> Vec<Violation> {
    let mut violations = Vec::new();
    for dependency in list(facade, "dependencies") {
        if text(dependency, "kind") == "dev" {
            continue;
        }
        let name = text(dependency, "name");
        let optional = dependency.get("optional").and_then(Value::as_bool) == Some(true);
        if stores.contains(&name) && !optional {
            violations.push(Violation::FacadeStoreNotOptional {
                store: name.to_owned(),
            });
        }
        if stores.contains(&name) {
            for sql in list(dependency, "features")
                .iter()
                .filter_map(Value::as_str)
            {
                violations.push(Violation::FacadeStoreSql {
                    feature: String::new(),
                    store: name.to_owned(),
                    sql: sql.to_owned(),
                });
            }
        }
    }
    violations
}

/// Gives the name of the store feature of a store crate: `NAME` for `pqauth-store-NAME` (WS-3).
fn store_feature(store: &str) -> &str {
    store.strip_prefix("pqauth-store-").unwrap_or(store)
}

/// Gives each local feature that the cargo feature `feature` enables, with `feature`
/// itself, and each dependency that it activates (WS-3).
///
/// The walk follows the local feature graph to its end. A `dep:` entry and a
/// `crate/feature` entry activate the dependency. A weak `crate?/feature` entry does
/// not activate it. An unknown feature activates nothing.
fn walk<'a>(features: &'a Value, feature: &'a str) -> (BTreeSet<&'a str>, BTreeSet<&'a str>) {
    let mut seen = BTreeSet::new();
    let mut dependencies = BTreeSet::new();
    let mut stack = vec![feature];
    while let Some(next) = stack.pop() {
        if !seen.insert(next) {
            continue;
        }
        for item in list(features, next).iter().filter_map(Value::as_str) {
            if let Some(dependency) = item.strip_prefix("dep:") {
                dependencies.insert(dependency);
            } else if let Some((name, _)) = item.split_once('/') {
                if !name.ends_with('?') {
                    // A `crate/feature` entry also enables the feature with the name `crate`.
                    dependencies.insert(name);
                    stack.push(name);
                }
            } else {
                stack.push(item);
            }
        }
    }
    (seen, dependencies)
}

/// The crate of the password hash (CRY-9).
const PASSWORD_HASH: &str = "argon2";

/// The feature crate that compiles the password code (WS-3).
const PASSWORD_FEATURE_CRATE: &str = "pqauth-credentials";

/// The crate of the password hash module. Its features other than `default` are not
/// examined, because its feature `password` is the intended path to argon2 (WS-3).
const PASSWORD_HASH_MODULE: &str = "pqauth-crypto";

/// Finds each workspace crate whose normal dependency tree contains the password hash
/// crate, but not `pqauth-credentials` (WS-3).
///
/// The resolve graph of `cargo metadata` unifies the features of all workspace crates.
/// Thus this check does not use it to find the features. It resolves the features of
/// each crate alone, from the declared dependencies. It examines the default features,
/// and each cargo feature of the crate alone.
#[must_use]
pub fn password_code(metadata: &Value) -> Vec<Violation> {
    members(metadata)
        .iter()
        .filter(|member| {
            let id = text(member.package, "id");
            let mut features = vec!["default"];
            if member.name != PASSWORD_HASH_MODULE {
                features.extend(
                    member
                        .package
                        .get("features")
                        .and_then(Value::as_object)
                        .into_iter()
                        .flat_map(|table| table.keys().map(String::as_str)),
                );
            }
            // A dependency for one platform can bring argon2, but it cannot permit it.
            features.into_iter().any(|feature| {
                normal_tree(metadata, id, feature, true).contains(PASSWORD_HASH)
                    && !normal_tree(metadata, id, feature, false).contains(PASSWORD_FEATURE_CRATE)
            })
        })
        .map(|member| Violation::PasswordCode {
            from: member.name.to_owned(),
        })
        .collect()
}

/// The crate of the fakes and fixtures. It enables the feature `password` (WS-3).
const TESTKIT: &str = "pqauth-testkit";

/// Finds each workspace crate with `pqauth-testkit` as a normal or a build dependency
/// (WS-3).
///
/// The testkit enables the password code. Thus only a test can use it. `xtask` is the
/// exception.
#[must_use]
pub fn testkit_dependencies(metadata: &Value) -> Vec<Violation> {
    members(metadata)
        .iter()
        .filter(|member| member.place != Place::Tool)
        .filter(|member| {
            list(member.package, "dependencies")
                .iter()
                .any(|dependency| {
                    text(dependency, "name") == TESTKIT && text(dependency, "kind") != "dev"
                })
        })
        .map(|member| Violation::TestkitDependency {
            from: member.name.to_owned(),
        })
        .collect()
}

/// Gives the name of each crate in the normal dependency tree of the crate `root`, with
/// `root`, when a build selects `root` alone with the feature `feature` (WS-3).
///
/// The walk enables the features that each crate requests, and repeats until no
/// feature is added. A dev dependency and a build dependency are not in the tree. If
/// `all_targets` is `false`, a dependency for one platform only is not in the tree.
fn normal_tree<'a>(
    metadata: &'a Value,
    root: &'a str,
    feature: &str,
    all_targets: bool,
) -> BTreeSet<&'a str> {
    let packages: BTreeMap<&str, &Value> = list(metadata, "packages")
        .iter()
        .map(|package| (text(package, "id"), package))
        .collect();
    let resolve = metadata.get("resolve").unwrap_or(&Value::Null);
    let nodes: BTreeMap<&str, &Value> = list(resolve, "nodes")
        .iter()
        .map(|node| (text(node, "id"), node))
        .collect();
    let mut requested: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    requested.insert(root, BTreeSet::from([feature.to_owned()]));
    loop {
        let mut added: Vec<(&str, String)> = Vec::new();
        let mut reached: Vec<&str> = Vec::new();
        for (id, features) in &requested {
            let Some(package) = packages.get(id) else {
                continue;
            };
            let (active, enabled) = enabled_dependencies(package, features);
            for dependency in list(package, "dependencies") {
                let key = dependency_key(dependency);
                let normal = dependency.get("kind").is_none_or(Value::is_null)
                    && (all_targets || dependency.get("target").is_none_or(Value::is_null));
                let optional = dependency.get("optional").and_then(Value::as_bool) == Some(true);
                if !normal || (optional && !active.contains(key)) {
                    continue;
                }
                let Some(target) = resolved(&packages, nodes.get(id), text(dependency, "name"))
                else {
                    continue;
                };
                let mut wanted: Vec<String> = list(dependency, "features")
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect();
                if dependency
                    .get("uses_default_features")
                    .and_then(Value::as_bool)
                    != Some(false)
                {
                    wanted.push("default".to_owned());
                }
                wanted.extend(
                    enabled
                        .iter()
                        .filter(|(name, _)| *name == key)
                        .map(|(_, feature)| (*feature).to_owned()),
                );
                added.extend(wanted.into_iter().map(|feature| (target, feature)));
                reached.push(target);
            }
        }
        // A dependency with no feature is also in the tree.
        let mut changed = false;
        for target in reached {
            if !requested.contains_key(target) {
                requested.insert(target, BTreeSet::new());
                changed = true;
            }
        }
        for (target, feature) in added {
            changed |= requested.entry(target).or_default().insert(feature);
        }
        if !changed {
            break;
        }
    }
    requested
        .keys()
        .filter_map(|id| packages.get(id).map(|package| text(package, "name")))
        .collect()
}

/// Gives the name by which the features of a crate refer to one of its dependencies.
fn dependency_key(dependency: &Value) -> &str {
    dependency
        .get("rename")
        .and_then(Value::as_str)
        .unwrap_or_else(|| text(dependency, "name"))
}

/// Finds the package of a dependency with the name `name` in the resolve node of a crate.
fn resolved<'a>(
    packages: &BTreeMap<&'a str, &'a Value>,
    node: Option<&&'a Value>,
    name: &str,
) -> Option<&'a str> {
    let node = node?;
    list(node, "deps")
        .iter()
        .map(|dep| text(dep, "pkg"))
        .find(|pkg| packages.get(pkg).map(|package| text(package, "name")) == Some(name))
}

/// Gives the optional dependencies that the features `features` of a crate enable, and
/// each feature that they enable on a dependency, as (dependency, feature) (WS-3).
///
/// A `dep:` entry enables the dependency. A `crate/feature` entry enables the dependency
/// and its feature. A weak `crate?/feature` entry enables the feature only when a
/// different entry enables the dependency.
fn enabled_dependencies<'a>(
    package: &'a Value,
    features: &BTreeSet<String>,
) -> (BTreeSet<&'a str>, Vec<(&'a str, &'a str)>) {
    let table = package.get("features").unwrap_or(&Value::Null);
    let mut active = BTreeSet::new();
    let mut enabled = Vec::new();
    let mut weak = Vec::new();
    let mut seen = BTreeSet::new();
    let mut stack: Vec<&str> = features.iter().map(String::as_str).collect();
    while let Some(next) = stack.pop() {
        if !seen.insert(next.to_owned()) {
            continue;
        }
        if table.get(next).is_none() {
            // An optional dependency that no `dep:` entry names has a feature of its own name.
            active.extend(
                list(package, "dependencies")
                    .iter()
                    .map(dependency_key)
                    .filter(|key| *key == next),
            );
        }
        for item in list(table, next).iter().filter_map(Value::as_str) {
            if let Some(name) = item.strip_prefix("dep:") {
                active.insert(name);
            } else if let Some((name, feature)) = item.split_once('/') {
                if let Some(name) = name.strip_suffix('?') {
                    weak.push((name, feature));
                } else {
                    active.insert(name);
                    enabled.push((name, feature));
                    stack.push(name);
                }
            } else {
                stack.push(item);
            }
        }
    }
    enabled.extend(weak.into_iter().filter(|(name, _)| active.contains(name)));
    (active, enabled)
}

/// The crates of classical primitives that only an interop crate can link (DEP-3).
const CLASSICAL_PRIMITIVES: [&str; 7] = [
    "rsa",
    "p256",
    "p384",
    "k256",
    "ed25519-dalek",
    "x25519-dalek",
    "ecdsa",
];

/// Finds each crate outside `crates/interop/` that links a classical primitive.
/// The walk does not go through an interop crate, because an interop crate is the permitted wrapper.
fn quarantine(metadata: &Value, members: &[Member<'_>]) -> Vec<Violation> {
    let names: BTreeMap<&str, &str> = list(metadata, "packages")
        .iter()
        .map(|package| (text(package, "id"), text(package, "name")))
        .collect();
    let resolve = metadata.get("resolve").unwrap_or(&Value::Null);
    let edges: BTreeMap<&str, Vec<&str>> = list(resolve, "nodes")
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
    let is_interop = |member: &Member<'_>| matches!(member.place, Place::Tier(Tier::Interop, _));
    let interop: BTreeSet<&str> = members
        .iter()
        .filter(|member| is_interop(member))
        .map(|member| text(member.package, "id"))
        .collect();
    let mut violations = Vec::new();
    for member in members.iter().filter(|member| !is_interop(member)) {
        // The declared direct dependencies include an optional dependency whose feature is off.
        // The resolve graph does not have such a dependency.
        let mut found: BTreeSet<&str> = list(member.package, "dependencies")
            .iter()
            .filter(|dependency| text(dependency, "kind") != "dev")
            .map(|dependency| text(dependency, "name"))
            .filter(|name| CLASSICAL_PRIMITIVES.contains(name))
            .collect();
        let mut seen = BTreeSet::new();
        let mut stack = vec![text(member.package, "id")];
        while let Some(id) = stack.pop() {
            for next in edges.get(id).into_iter().flatten() {
                if interop.contains(next) || !seen.insert(*next) {
                    continue;
                }
                let name = names.get(next).copied().unwrap_or_default();
                if CLASSICAL_PRIMITIVES.contains(&name) {
                    found.insert(name);
                }
                stack.push(next);
            }
        }
        violations.extend(
            found
                .into_iter()
                .map(|primitive| Violation::ClassicalPrimitive {
                    from: member.name.to_owned(),
                    primitive: primitive.to_owned(),
                }),
        );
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
        metadata_with_registry(crates, &[])
    }

    /// Makes a fixture of `cargo metadata` with crates from the registry.
    /// Each registry crate is (name, dependencies). The resolve graph has each dependency
    /// that has a package in the fixture.
    fn metadata_with_registry(
        crates: &[(&str, &str, &[Dep<'_>])],
        registry: &[(&str, &[Dep<'_>])],
    ) -> Value {
        let all = crates
            .iter()
            .map(|(name, folder, deps)| (*name, format!("/w/{folder}"), *deps))
            .chain(
                registry
                    .iter()
                    .map(|(name, deps)| (*name, format!("/registry/{name}"), *deps)),
            );
        let names: Vec<&str> = crates
            .iter()
            .map(|(name, _, _)| *name)
            .chain(registry.iter().map(|(name, _)| *name))
            .collect();
        let mut packages = Vec::new();
        let mut nodes = Vec::new();
        for (name, folder, deps) in all {
            let dependencies: Vec<Value> = deps
                .iter()
                .map(|(dep, kind)| json!({ "name": dep, "kind": kind }))
                .collect();
            packages.push(json!({
                "name": name,
                "id": format!("{name} 0.0.0"),
                "manifest_path": format!("{folder}/Cargo.toml"),
                "dependencies": dependencies,
            }));
            let edges: Vec<Value> = deps
                .iter()
                .filter(|(dep, _)| names.contains(dep))
                .map(|(dep, kind)| {
                    json!({
                        "name": dep,
                        "pkg": format!("{dep} 0.0.0"),
                        "dep_kinds": [{ "kind": kind, "target": null }],
                    })
                })
                .collect();
            nodes.push(json!({ "id": format!("{name} 0.0.0"), "deps": edges }));
        }
        let members: Vec<String> = crates
            .iter()
            .map(|(name, _, _)| format!("{name} 0.0.0"))
            .collect();
        json!({
            "packages": packages,
            "workspace_members": members,
            "workspace_root": "/w",
            "resolve": { "nodes": nodes },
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
    fn ws_1_the_test_worker_is_a_tool_and_can_use_a_crate_of_each_tier() {
        let metadata = metadata(&[
            (
                "pqauth-worker-tests",
                "crates/tools/worker-tests",
                &[("pqauth-store-d1", None)],
            ),
            ("pqauth-store-d1", "crates/storage/d1", &[]),
        ]);
        assert_eq!(check(&metadata), vec![]);
    }

    #[test]
    fn ws_1_the_conformance_provider_is_a_tool_and_can_use_a_crate_of_each_tier() {
        let metadata = metadata(&[
            (
                "pqauth-conformance-provider",
                "crates/tools/conformance-provider",
                &[("pqauth-store-sqlite", None)],
            ),
            ("pqauth-store-sqlite", "crates/storage/sqlite", &[]),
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

    #[test]
    fn ws_2_a_feature_crate_that_depends_on_a_different_feature_crate_fails() {
        let metadata = metadata(&[
            (
                "pqauth-credentials",
                "crates/features/credentials",
                &[("pqauth-tokens", None)],
            ),
            ("pqauth-tokens", "crates/features/tokens", &[]),
        ]);
        assert_eq!(
            check(&metadata),
            vec![Violation::FeaturePair {
                from: "pqauth-credentials".into(),
                to: "pqauth-tokens".into(),
            }]
        );
    }

    #[test]
    fn ws_2_the_permitted_feature_pairs_pass() {
        let pairs = [
            ("organizations", "access"),
            ("admin", "access"),
            ("oauth-provider", "tokens"),
            ("api-keys", "access"),
            ("scim", "organizations"),
            ("sso", "oauth-client"),
            ("sso", "organizations"),
        ];
        for (from, to) in pairs {
            let from_folder = format!("crates/features/{from}");
            let to_folder = format!("crates/features/{to}");
            let metadata = metadata(&[
                (from, from_folder.as_str(), &[(to, None)]),
                (to, to_folder.as_str(), &[]),
            ]);
            assert_eq!(check(&metadata), vec![], "{from} -> {to}");
        }
    }

    #[test]
    fn ws_2_a_permitted_feature_pair_in_the_other_direction_fails() {
        let metadata = metadata(&[
            (
                "pqauth-access",
                "crates/features/access",
                &[("pqauth-organizations", None)],
            ),
            ("pqauth-organizations", "crates/features/organizations", &[]),
        ]);
        assert_eq!(
            check(&metadata),
            vec![Violation::FeaturePair {
                from: "pqauth-access".into(),
                to: "pqauth-organizations".into(),
            }]
        );
    }

    #[test]
    fn ws_2_a_crate_outside_interop_that_links_a_classical_primitive_fails() {
        let metadata = metadata_with_registry(
            &[(
                "pqauth-core",
                "crates/kernel/core",
                &[("ecdsa-helper", None)],
            )],
            &[("ecdsa-helper", &[("p256", None)]), ("p256", &[])],
        );
        assert_eq!(
            check(&metadata),
            vec![Violation::ClassicalPrimitive {
                from: "pqauth-core".into(),
                primitive: "p256".into(),
            }]
        );
    }

    #[test]
    fn ws_2_each_classical_primitive_of_dep_3_is_refused() {
        let primitives = [
            "rsa",
            "p256",
            "p384",
            "k256",
            "ed25519-dalek",
            "x25519-dalek",
            "ecdsa",
        ];
        for primitive in primitives {
            let metadata = metadata_with_registry(
                &[("pqauth", "crates/pqauth", &[(primitive, None)])],
                &[(primitive, &[])],
            );
            assert_eq!(
                check(&metadata),
                vec![Violation::ClassicalPrimitive {
                    from: "pqauth".into(),
                    primitive: primitive.into(),
                }],
                "{primitive}"
            );
        }
    }

    #[test]
    fn ws_2_an_interop_crate_can_link_a_classical_primitive() {
        let metadata = metadata_with_registry(
            &[(
                "pqauth-interop-classical-jose",
                "crates/interop/classical-jose",
                &[("rsa", None)],
            )],
            &[("rsa", &[])],
        );
        assert_eq!(check(&metadata), vec![]);
    }

    #[test]
    fn ws_2_a_feature_crate_can_link_a_classical_primitive_through_an_interop_crate() {
        let metadata = metadata_with_registry(
            &[
                (
                    "pqauth-oauth-client",
                    "crates/features/oauth-client",
                    &[("pqauth-interop-classical-jose", None)],
                ),
                (
                    "pqauth-interop-classical-jose",
                    "crates/interop/classical-jose",
                    &[("rsa", None)],
                ),
            ],
            &[("rsa", &[])],
        );
        assert_eq!(check(&metadata), vec![]);
    }

    #[test]
    fn ws_2_a_classical_primitive_as_a_dev_dependency_passes() {
        let metadata = metadata_with_registry(
            &[(
                "pqauth-jose",
                "crates/foundation/jose",
                &[("p256", Some("dev"))],
            )],
            &[("p256", &[])],
        );
        assert_eq!(check(&metadata), vec![]);
    }

    #[test]
    fn ws_2_an_optional_classical_primitive_that_is_not_enabled_fails() {
        // The feature of the optional dependency is off: the resolve graph does not have p256.
        let mut metadata = metadata(&[("pqauth-core", "crates/kernel/core", &[("p256", None)])]);
        metadata
            .pointer_mut("/packages/0/dependencies/0")
            .and_then(Value::as_object_mut)
            .expect("the fixture has one dependency")
            .insert("optional".into(), Value::Bool(true));
        assert_eq!(
            check(&metadata),
            vec![Violation::ClassicalPrimitive {
                from: "pqauth-core".into(),
                primitive: "p256".into(),
            }]
        );
    }

    #[test]
    fn ws_1_windows_paths_give_the_correct_tiers() {
        let metadata = json!({
            "packages": [
                {
                    "name": "pqauth-core",
                    "id": "pqauth-core 0.0.0",
                    "manifest_path": "C:\\w\\crates\\kernel\\core\\Cargo.toml",
                    "dependencies": [{ "name": "pqauth-credentials", "kind": null }],
                },
                {
                    "name": "pqauth-credentials",
                    "id": "pqauth-credentials 0.0.0",
                    "manifest_path": "C:\\w\\crates\\features\\credentials\\Cargo.toml",
                    "dependencies": [],
                },
            ],
            "workspace_members": ["pqauth-core 0.0.0", "pqauth-credentials 0.0.0"],
            "workspace_root": "C:\\w",
            "resolve": { "nodes": [] },
        });
        assert_eq!(
            check(&metadata),
            vec![Violation::HigherTier {
                from: "pqauth-core".into(),
                to: "pqauth-credentials".into(),
            }]
        );
    }

    /// Makes a fixture of `cargo metadata` with one store crate that depends on the
    /// credentials crate. `optional` and `features` are the values of the store manifest.
    fn store_metadata(optional: bool, features: &Value) -> Value {
        json!({
            "packages": [
                {
                    "name": "pqauth-store-sqlite",
                    "id": "pqauth-store-sqlite 0.0.0",
                    "manifest_path": "/w/crates/storage/sqlite/Cargo.toml",
                    "dependencies": [
                        { "name": "pqauth-credentials", "kind": null, "optional": optional },
                        { "name": "pqauth-core", "kind": null, "optional": false },
                        { "name": "pqauth-testkit", "kind": "dev", "optional": false },
                    ],
                    "features": features,
                },
                {
                    "name": "pqauth-credentials",
                    "id": "pqauth-credentials 0.0.0",
                    "manifest_path": "/w/crates/features/credentials/Cargo.toml",
                    "dependencies": [],
                    "features": {},
                },
                {
                    "name": "pqauth-core",
                    "id": "pqauth-core 0.0.0",
                    "manifest_path": "/w/crates/kernel/core/Cargo.toml",
                    "dependencies": [],
                    "features": {},
                },
                {
                    "name": "pqauth-testkit",
                    "id": "pqauth-testkit 0.0.0",
                    "manifest_path": "/w/crates/tools/testkit/Cargo.toml",
                    "dependencies": [{ "name": "pqauth-credentials", "kind": null, "optional": false }],
                    "features": {},
                },
            ],
            "workspace_members": [
                "pqauth-store-sqlite 0.0.0",
                "pqauth-credentials 0.0.0",
                "pqauth-core 0.0.0",
                "pqauth-testkit 0.0.0",
            ],
            "workspace_root": "/w",
            "resolve": { "nodes": [] },
        })
    }

    fn store_feature_violation() -> Vec<Violation> {
        vec![Violation::StoreFeature {
            from: "pqauth-store-sqlite".into(),
            to: "pqauth-credentials".into(),
        }]
    }

    #[test]
    fn sto_2_a_store_crate_with_an_optional_feature_crate_and_a_cargo_feature_of_the_same_name_passes()
     {
        let metadata = store_metadata(true, &json!({ "credentials": ["dep:pqauth-credentials"] }));
        assert_eq!(store_features(&metadata), vec![]);
    }

    #[test]
    fn sto_2_a_store_crate_without_the_credentials_feature_has_no_dependency_on_pqauth_credentials()
    {
        let metadata = store_metadata(false, &json!({}));
        assert_eq!(store_features(&metadata), store_feature_violation());
    }

    #[test]
    fn sto_2_a_store_crate_with_no_cargo_feature_for_the_feature_crate_fails() {
        let metadata = store_metadata(true, &json!({ "other": ["dep:pqauth-credentials"] }));
        assert_eq!(store_features(&metadata), store_feature_violation());
    }

    #[test]
    fn sto_2_a_store_crate_with_the_cargo_feature_of_a_feature_crate_in_its_default_fails() {
        let metadata = store_metadata(
            true,
            &json!({
                "credentials": ["dep:pqauth-credentials"],
                "default": ["credentials"],
            }),
        );
        assert_eq!(store_features(&metadata), store_feature_violation());
    }

    /// Makes the fixture of a store crate with the credentials feature and the `default`
    /// list and the other features of `extra`.
    fn store_metadata_with_default(extra: &Value) -> Value {
        let mut features = extra.as_object().unwrap().clone();
        features.insert("credentials".into(), json!(["dep:pqauth-credentials"]));
        store_metadata(true, &Value::Object(features))
    }

    #[test]
    fn sto_2_a_store_crate_with_the_feature_crate_as_a_dep_entry_in_its_default_fails() {
        let metadata = store_metadata_with_default(&json!({
            "default": ["dep:pqauth-credentials"],
        }));
        assert_eq!(store_features(&metadata), store_feature_violation());
    }

    #[test]
    fn sto_2_a_store_crate_with_an_alias_of_one_level_in_its_default_fails() {
        let metadata = store_metadata_with_default(&json!({
            "default": ["passwords"],
            "passwords": ["credentials"],
        }));
        assert_eq!(store_features(&metadata), store_feature_violation());
    }

    #[test]
    fn sto_2_a_store_crate_with_an_alias_of_two_levels_in_its_default_fails() {
        let metadata = store_metadata_with_default(&json!({
            "default": ["everything"],
            "everything": ["passwords"],
            "passwords": ["dep:pqauth-credentials"],
        }));
        assert_eq!(store_features(&metadata), store_feature_violation());
    }

    #[test]
    fn sto_2_a_store_crate_with_a_feature_of_the_feature_crate_in_its_default_fails() {
        let metadata = store_metadata_with_default(&json!({
            "default": ["extra"],
            "extra": ["pqauth-credentials/serde"],
        }));
        assert_eq!(store_features(&metadata), store_feature_violation());
    }

    #[test]
    fn sto_2_a_weak_feature_of_the_feature_crate_in_the_default_passes() {
        // A weak entry enables the feature only when a different entry enables the
        // dependency. Thus it does not enable the dependency.
        let metadata = store_metadata_with_default(&json!({
            "default": ["extra"],
            "extra": ["pqauth-credentials?/serde"],
        }));
        assert_eq!(store_features(&metadata), vec![]);
    }

    #[test]
    fn sto_2_a_default_that_enables_only_other_features_passes() {
        let metadata = store_metadata_with_default(&json!({
            "default": ["tracing", "a"],
            "tracing": [],
            "a": ["b", "pqauth-core/std"],
            "b": ["a"],
        }));
        assert_eq!(store_features(&metadata), vec![]);
    }

    /// Makes a fixture of `cargo metadata` with the facade, its feature crates and
    /// two store crates. `features` is the feature table of the facade manifest.
    fn facade_metadata(features: &Value) -> Value {
        let package = |name: &str, folder: &str, dependencies: Value, features: Value| {
            json!({
                "name": name,
                "id": format!("{name} 0.0.0"),
                "manifest_path": format!("/w/{folder}/Cargo.toml"),
                "dependencies": dependencies,
                "features": features,
            })
        };
        let optional = |name: &str| json!({ "name": name, "kind": null, "optional": true });
        json!({
            "packages": [
                package(
                    "pqauth",
                    "crates/pqauth",
                    json!([
                        optional("pqauth-credentials"),
                        optional("pqauth-store-postgres"),
                        optional("pqauth-store-sqlite"),
                        optional("pqauth-passwordless"),
                        optional("pqauth-two-factor"),
                    ]),
                    features.clone(),
                ),
                package("pqauth-credentials", "crates/features/credentials", json!([]), json!({})),
                package("pqauth-passwordless", "crates/features/passwordless", json!([]), json!({})),
                package("pqauth-two-factor", "crates/features/two-factor", json!([]), json!({})),
                package("pqauth-store-postgres", "crates/storage/postgres", json!([]), json!({})),
                package("pqauth-store-sqlite", "crates/storage/sqlite", json!([]), json!({})),
            ],
            "workspace_members": [
                "pqauth 0.0.0",
                "pqauth-credentials 0.0.0",
                "pqauth-passwordless 0.0.0",
                "pqauth-two-factor 0.0.0",
                "pqauth-store-postgres 0.0.0",
                "pqauth-store-sqlite 0.0.0",
            ],
            "workspace_root": "/w",
            "resolve": { "nodes": [] },
        })
    }

    /// The feature table of the facade that WS-3 gives, for the crates that exist.
    fn facade_features_of_ws_3() -> Value {
        json!({
            "credentials": [
                "dep:pqauth-credentials",
                "pqauth-store-postgres?/credentials",
                "pqauth-store-sqlite?/credentials",
            ],
            "passwordless": [
                "dep:pqauth-passwordless",
                "pqauth-store-postgres?/passwordless",
                "pqauth-store-sqlite?/passwordless",
            ],
            "two-factor": [
                "dep:pqauth-two-factor",
                "pqauth-store-postgres?/two-factor",
                "pqauth-store-sqlite?/two-factor",
            ],
            "postgres": ["dep:pqauth-store-postgres"],
            "sqlite": ["dep:pqauth-store-sqlite"],
        })
    }

    #[test]
    fn ws_3_the_facade_features_of_ws_3_pass() {
        let metadata = facade_metadata(&facade_features_of_ws_3());
        assert_eq!(facade_features(&metadata), vec![]);
    }

    #[test]
    fn ws_3_a_facade_with_a_default_feature_fails() {
        let mut features = facade_features_of_ws_3();
        features
            .as_object_mut()
            .unwrap()
            .insert("default".into(), json!(["credentials"]));
        let metadata = facade_metadata(&features);
        assert_eq!(facade_features(&metadata), vec![Violation::FacadeDefault]);
    }

    #[test]
    fn ws_3_a_facade_feature_with_no_weak_entry_for_a_store_fails() {
        let mut features = facade_features_of_ws_3();
        features.as_object_mut().unwrap().insert(
            "credentials".into(),
            json!([
                "dep:pqauth-credentials",
                "pqauth-store-postgres?/credentials",
            ]),
        );
        let metadata = facade_metadata(&features);
        assert_eq!(
            facade_features(&metadata),
            vec![Violation::FacadeStoreFeature {
                feature: "credentials".into(),
                store: "pqauth-store-sqlite".into(),
            }]
        );
    }

    #[test]
    fn ws_3_a_facade_feature_with_a_strong_entry_for_a_store_fails() {
        // A strong entry also enables the store crate. Then the store is not the
        // selection of the application. The weak entry is also present. Thus only the
        // condition for a strong entry refuses the manifest.
        let mut features = facade_features_of_ws_3();
        features.as_object_mut().unwrap().insert(
            "credentials".into(),
            json!([
                "dep:pqauth-credentials",
                "pqauth-store-postgres?/credentials",
                "pqauth-store-postgres/credentials",
                "pqauth-store-sqlite?/credentials",
            ]),
        );
        let metadata = facade_metadata(&features);
        assert_eq!(
            facade_features(&metadata),
            vec![
                Violation::FacadeActivatesStore {
                    feature: "credentials".into(),
                    store: "pqauth-store-postgres".into(),
                },
                Violation::FacadeStoreFeature {
                    feature: "credentials".into(),
                    store: "pqauth-store-postgres".into(),
                },
            ]
        );
    }

    /// Gives a copy of the WS-3 feature table with `feature` set to `items`.
    fn facade_features_with(feature: &str, items: &Value) -> Value {
        let mut features = facade_features_of_ws_3();
        features
            .as_object_mut()
            .unwrap()
            .insert(feature.into(), items.clone());
        features
    }

    #[test]
    fn ws_3_a_facade_feature_that_enables_a_store_feature_fails() {
        // The local feature `postgres` activates the store crate.
        let features = facade_features_with(
            "credentials",
            &json!([
                "dep:pqauth-credentials",
                "postgres",
                "pqauth-store-postgres?/credentials",
                "pqauth-store-sqlite?/credentials",
            ]),
        );
        let metadata = facade_metadata(&features);
        assert_eq!(
            facade_features(&metadata),
            vec![Violation::FacadeActivatesStore {
                feature: "credentials".into(),
                store: "pqauth-store-postgres".into(),
            }]
        );
    }

    #[test]
    fn ws_3_a_facade_feature_that_enables_a_store_crate_next_to_its_weak_entry_fails() {
        let features = facade_features_with(
            "credentials",
            &json!([
                "dep:pqauth-credentials",
                "dep:pqauth-store-postgres",
                "pqauth-store-postgres?/credentials",
                "pqauth-store-sqlite?/credentials",
            ]),
        );
        let metadata = facade_metadata(&features);
        assert_eq!(
            facade_features(&metadata),
            vec![Violation::FacadeActivatesStore {
                feature: "credentials".into(),
                store: "pqauth-store-postgres".into(),
            }]
        );
    }

    #[test]
    fn ws_3_a_store_feature_that_enables_two_store_crates_fails() {
        let features = facade_features_with(
            "postgres",
            &json!(["dep:pqauth-store-postgres", "dep:pqauth-store-sqlite"]),
        );
        let metadata = facade_metadata(&features);
        assert_eq!(
            facade_features(&metadata),
            vec![Violation::FacadeActivatesStore {
                feature: "postgres".into(),
                store: "pqauth-store-sqlite".into(),
            }]
        );
    }

    #[test]
    fn ws_3_a_store_crate_with_no_store_feature_of_its_name_fails() {
        // The store feature of `pqauth-store-postgres` is `postgres`.
        let mut features = facade_features_of_ws_3();
        let table = features.as_object_mut().unwrap();
        table.remove("postgres");
        table.insert("pg".into(), json!(["dep:pqauth-store-postgres"]));
        let metadata = facade_metadata(&features);
        assert_eq!(
            facade_features(&metadata),
            vec![
                Violation::FacadeActivatesStore {
                    feature: "pg".into(),
                    store: "pqauth-store-postgres".into(),
                },
                Violation::FacadeNoStoreFeature {
                    store: "pqauth-store-postgres".into(),
                },
            ]
        );
    }

    #[test]
    fn ws_3_a_store_dependency_of_the_facade_that_is_not_optional_fails() {
        let mut metadata = facade_metadata(&facade_features_of_ws_3());
        *metadata
            .pointer_mut("/packages/0/dependencies/2/optional")
            .unwrap() = json!(false);
        assert_eq!(
            facade_features(&metadata),
            vec![Violation::FacadeStoreNotOptional {
                store: "pqauth-store-sqlite".into(),
            }]
        );
    }

    #[test]
    fn ws_3_a_store_feature_that_enables_the_sql_of_a_feature_fails() {
        // Then the facade feature `postgres` alone gives the SQL of the credentials feature.
        let features = facade_features_with(
            "postgres",
            &json!([
                "dep:pqauth-store-postgres",
                "pqauth-store-postgres?/credentials",
            ]),
        );
        let metadata = facade_metadata(&features);
        assert_eq!(
            facade_features(&metadata),
            vec![Violation::FacadeStoreSql {
                feature: "postgres".into(),
                store: "pqauth-store-postgres".into(),
                sql: "credentials".into(),
            }]
        );
    }

    #[test]
    fn ws_3_a_store_dependency_of_the_facade_with_features_fails() {
        let mut metadata = facade_metadata(&facade_features_of_ws_3());
        *metadata.pointer_mut("/packages/0/dependencies/1").unwrap() = json!({
            "name": "pqauth-store-postgres",
            "kind": null,
            "optional": true,
            "features": ["credentials"],
        });
        assert_eq!(
            facade_features(&metadata),
            vec![Violation::FacadeStoreSql {
                feature: String::new(),
                store: "pqauth-store-postgres".into(),
                sql: "credentials".into(),
            }]
        );
    }

    /// Makes one package of a fixture of `cargo metadata`. A registry crate has a folder
    /// that starts with `/registry/`.
    fn package(name: &str, folder: &str, dependencies: &Value, features: &Value) -> Value {
        json!({
            "name": name,
            "id": format!("{name} 0.0.0"),
            "manifest_path": format!("{folder}/Cargo.toml"),
            "dependencies": dependencies,
            "features": features,
        })
    }

    /// Makes one declared dependency: the name, the kind, `optional`, and the features
    /// that the dependency enables. The default features are on.
    fn declared(name: &str, kind: Option<&str>, optional: bool, features: &[&str]) -> Value {
        json!({
            "name": name,
            "kind": kind,
            "optional": optional,
            "uses_default_features": true,
            "features": features,
        })
    }

    /// Makes a fixture of `cargo metadata --all-features` from workspace packages and
    /// registry packages. The resolve graph has each declared dependency, as with all
    /// features on: thus it is the unified graph of a workspace build.
    fn tree_metadata(workspace: &[Value], registry: &[Value]) -> Value {
        let packages: Vec<Value> = workspace.iter().chain(registry).cloned().collect();
        let nodes: Vec<Value> = packages
            .iter()
            .map(|package| {
                let deps: Vec<Value> = list(package, "dependencies")
                    .iter()
                    .map(|dependency| {
                        let name = text(dependency, "name");
                        json!({
                            "name": name.replace('-', "_"),
                            "pkg": format!("{name} 0.0.0"),
                            "dep_kinds": [{ "kind": dependency["kind"], "target": null }],
                        })
                    })
                    .collect();
                json!({ "id": text(package, "id"), "deps": deps })
            })
            .collect();
        let members: Vec<&str> = workspace
            .iter()
            .map(|package| text(package, "id"))
            .collect();
        json!({
            "packages": packages,
            "workspace_members": members,
            "workspace_root": "/w",
            "resolve": { "nodes": nodes },
        })
    }

    /// Makes a fixture of the password crates (WS-3): `pqauth-crypto` with the features
    /// `crypto_features` and `argon2` as an optional dependency if `optional`,
    /// `pqauth-core` with the dependencies `core`, `pqauth-credentials` that enables
    /// the feature `password`, and `pqauth-testkit` that depends on `pqauth-credentials`.
    fn password_metadata(optional: bool, crypto_features: &Value, core: &Value) -> Value {
        tree_metadata(
            &[
                package(
                    "pqauth-crypto",
                    "/w/crates/foundation/crypto",
                    &json!([declared("argon2", None, optional, &[])]),
                    crypto_features,
                ),
                package("pqauth-core", "/w/crates/kernel/core", core, &json!({})),
                package(
                    "pqauth-credentials",
                    "/w/crates/features/credentials",
                    &json!([
                        declared("pqauth-core", None, false, &[]),
                        declared("pqauth-crypto", None, false, &["password"]),
                    ]),
                    &json!({}),
                ),
                package(
                    "pqauth-testkit",
                    "/w/crates/tools/testkit",
                    &json!([declared("pqauth-credentials", None, false, &[])]),
                    &json!({}),
                ),
            ],
            &[package(
                "argon2",
                "/registry/argon2",
                &json!([]),
                &json!({}),
            )],
        )
    }

    /// The features of `pqauth-crypto` when `argon2` is optional.
    fn password_feature() -> Value {
        json!({ "password": ["dep:argon2"] })
    }

    /// The dependencies of a `pqauth-core` that does not enable the feature `password`.
    fn core_without_password() -> Value {
        json!([declared("pqauth-crypto", None, false, &[])])
    }

    fn password_code_violations(names: &[&str]) -> Vec<Violation> {
        names
            .iter()
            .map(|name| Violation::PasswordCode {
                from: (*name).into(),
            })
            .collect()
    }

    #[test]
    fn ws_3_the_kernel_tree_has_no_argon2_when_only_pqauth_credentials_enables_the_password_feature()
     {
        // The unified graph of the workspace has the edge pqauth-crypto -> argon2. The
        // tree of pqauth-core alone does not have it.
        let metadata = password_metadata(true, &password_feature(), &core_without_password());
        assert_eq!(password_code(&metadata), vec![]);
    }

    #[test]
    fn ws_3_a_crate_with_argon2_in_its_tree_and_no_pqauth_credentials_fails() {
        let metadata = password_metadata(false, &json!({}), &core_without_password());
        assert_eq!(
            password_code(&metadata),
            password_code_violations(&["pqauth-crypto", "pqauth-core"])
        );
    }

    #[test]
    fn ws_3_a_default_feature_that_enables_the_password_feature_fails() {
        let metadata = password_metadata(
            true,
            &json!({ "default": ["password"], "password": ["dep:argon2"] }),
            &core_without_password(),
        );
        assert_eq!(
            password_code(&metadata),
            password_code_violations(&["pqauth-crypto", "pqauth-core"])
        );
    }

    #[test]
    fn ws_3_a_kernel_crate_that_enables_the_password_feature_fails() {
        let metadata = password_metadata(
            true,
            &password_feature(),
            &json!([declared("pqauth-crypto", None, false, &["password"])]),
        );
        assert_eq!(
            password_code(&metadata),
            password_code_violations(&["pqauth-core"])
        );
    }

    #[test]
    fn ws_3_a_cargo_feature_that_forwards_to_the_password_feature_fails_also_when_it_is_off() {
        let core = json!([declared("pqauth-crypto", None, false, &[])]);
        let mut metadata = password_metadata(true, &password_feature(), &core);
        let features = metadata
            .pointer_mut("/packages/1/features")
            .expect("the fixture has pqauth-core");
        *features = json!({ "password": ["pqauth-crypto/password"] });
        assert_eq!(
            password_code(&metadata),
            password_code_violations(&["pqauth-core"])
        );
        *metadata.pointer_mut("/packages/1/features").unwrap() = json!({
            "default": ["password"],
            "password": ["pqauth-crypto/password"],
        });
        assert_eq!(
            password_code(&metadata),
            password_code_violations(&["pqauth-core"])
        );
    }

    #[test]
    fn ws_3_a_dev_dependency_that_enables_the_password_feature_passes() {
        let metadata = password_metadata(
            true,
            &password_feature(),
            &json!([
                declared("pqauth-crypto", None, false, &[]),
                declared("pqauth-crypto", Some("dev"), false, &["password"]),
            ]),
        );
        assert_eq!(password_code(&metadata), vec![]);
    }

    #[test]
    fn ws_3_a_dependency_on_argon2_with_no_default_features_and_no_features_fails() {
        let mut argon2 = declared("argon2", None, false, &[]);
        argon2
            .as_object_mut()
            .expect("a declared dependency is an object")
            .insert("uses_default_features".into(), json!(false));
        let metadata = password_metadata(
            true,
            &password_feature(),
            &json!([declared("pqauth-crypto", None, false, &[]), argon2]),
        );
        assert_eq!(
            password_code(&metadata),
            password_code_violations(&["pqauth-core"])
        );
    }

    #[test]
    fn ws_3_a_dependency_on_pqauth_credentials_for_one_platform_does_not_permit_argon2() {
        let mut credentials = declared("pqauth-credentials", None, false, &[]);
        credentials
            .as_object_mut()
            .expect("a declared dependency is an object")
            .insert("target".into(), json!("cfg(windows)"));
        let metadata = password_metadata(
            true,
            &password_feature(),
            &json!([
                declared("pqauth-crypto", None, false, &["password"]),
                credentials
            ]),
        );
        assert_eq!(
            password_code(&metadata),
            password_code_violations(&["pqauth-core"])
        );
    }

    #[test]
    fn ws_3_a_path_to_argon2_for_one_platform_counts() {
        let mut crypto = declared("pqauth-crypto", None, false, &["password"]);
        crypto
            .as_object_mut()
            .expect("a declared dependency is an object")
            .insert("target".into(), json!("cfg(windows)"));
        let metadata = password_metadata(true, &password_feature(), &json!([crypto]));
        assert_eq!(
            password_code(&metadata),
            password_code_violations(&["pqauth-core"])
        );
    }

    #[test]
    fn ws_3_a_cargo_feature_that_also_enables_pqauth_credentials_passes() {
        let mut metadata = password_metadata(
            true,
            &password_feature(),
            &json!([
                declared("pqauth-crypto", None, false, &[]),
                declared("pqauth-credentials", None, true, &[]),
            ]),
        );
        *metadata.pointer_mut("/packages/1/features").unwrap() = json!({
            "credentials": ["dep:pqauth-credentials", "pqauth-crypto/password"],
        });
        assert_eq!(password_code(&metadata), vec![]);
    }

    /// Makes a fixture with `pqauth-testkit`, `xtask` with the testkit as a normal
    /// dependency, and the facade crate with the testkit as a dependency of the kind `kind`.
    fn testkit_metadata(kind: Option<&str>) -> Value {
        tree_metadata(
            &[
                package(
                    "pqauth-testkit",
                    "/w/crates/tools/testkit",
                    &json!([]),
                    &json!({}),
                ),
                package(
                    "xtask",
                    "/w/crates/tools/xtask",
                    &json!([declared("pqauth-testkit", None, false, &[])]),
                    &json!({}),
                ),
                package(
                    "pqauth",
                    "/w/crates/pqauth",
                    &json!([declared("pqauth-testkit", kind, false, &[])]),
                    &json!({}),
                ),
            ],
            &[],
        )
    }

    #[test]
    fn ws_3_a_crate_with_pqauth_testkit_in_its_dependencies_fails() {
        assert_eq!(
            testkit_dependencies(&testkit_metadata(None)),
            vec![Violation::TestkitDependency {
                from: "pqauth".into()
            }]
        );
    }

    #[test]
    fn ws_3_a_crate_with_pqauth_testkit_in_its_build_dependencies_fails() {
        assert_eq!(
            testkit_dependencies(&testkit_metadata(Some("build"))),
            vec![Violation::TestkitDependency {
                from: "pqauth".into()
            }]
        );
    }

    #[test]
    fn ws_3_pqauth_testkit_as_a_dev_dependency_and_in_xtask_passes() {
        assert_eq!(testkit_dependencies(&testkit_metadata(Some("dev"))), vec![]);
    }
}
