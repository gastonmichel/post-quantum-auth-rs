//! The build of a packed store crate, as an application does it (QA-12, STO-18).
//!
//! `cargo xtask check-store-package` packs each store crate of [`STORES`] with `cargo
//! package`. For each [`Case`], it extracts the crate into a new directory outside the
//! workspace and builds a sample application that depends on the extracted crate by path.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The Postgres store crate that the check packs.
pub const PACKAGE: &str = "pqauth-store-postgres";

/// The SQLite store crate that the check packs.
pub const SQLITE_PACKAGE: &str = "pqauth-store-sqlite";

/// One store crate that the check packs, with its sample application and its builds.
#[derive(Debug)]
pub struct Store {
    /// The name of the store crate.
    pub package: &'static str,
    /// The source of the sample application.
    pub sample_main: &'static str,
    /// The builds of the sample application.
    pub cases: &'static [Case],
}

/// The store crates that the check packs (QA-12, step 5).
pub const STORES: [Store; 2] = [
    Store {
        package: PACKAGE,
        sample_main: SAMPLE_MAIN,
        cases: &CASES,
    },
    Store {
        package: SQLITE_PACKAGE,
        sample_main: SQLITE_SAMPLE_MAIN,
        cases: &SQLITE_CASES,
    },
];

/// The workspace crates that the store crate depends on. They are not on crates.io yet.
/// Thus the check packs them with the store crate, and the sample application
/// patches each one to its packed files.
pub const INTERNAL_DEPENDENCIES: [&str; 18] = [
    "pqauth-store-sql",
    "pqauth-credentials",
    "pqauth-core",
    "pqauth-types",
    "pqauth-rt",
    "pqauth-codec",
    "pqauth-crypto",
    "pqauth-two-factor",
    "pqauth-passwordless",
    "pqauth-oauth-client",
    "pqauth-tokens",
    "pqauth-jose",
    "pqauth-access",
    "pqauth-api-keys",
    "pqauth-organizations",
    "pqauth-admin",
    "pqauth-oauth-provider",
    "pqauth-passkeys",
];

/// A database URL that points to a closed port.
pub const CLOSED_PORT_URL: &str = "postgres://127.0.0.1:1/x";

/// A SQLite database URL to a file in a directory that does not exist.
pub const SQLITE_MISSING_FILE_URL: &str = "sqlite:///pqauth-no-such-directory/x.db";

/// One build of the sample application.
#[derive(Debug)]
pub struct Case {
    /// The name of the case. It is also the name of its directory.
    pub name: &'static str,
    /// A file or a directory that the check deletes from the extracted crate.
    pub removed_file: Option<&'static str>,
    /// The value of `DATABASE_URL` for the build. With `None`, the variable is not set.
    pub database_url: Option<&'static str>,
    /// With `None`, the build must pass. Else the build must fail, and its error output
    /// must contain this text of the sqlx macro.
    pub expected_error: Option<&'static str>,
}

/// The builds of QA-12, step 5, and two builds that show that each file is necessary.
pub const CASES: [Case; 4] = [
    Case {
        name: "no-database-url",
        removed_file: None,
        database_url: None,
        expected_error: None,
    },
    Case {
        name: "database-url-to-a-closed-port",
        removed_file: None,
        database_url: Some(CLOSED_PORT_URL),
        expected_error: None,
    },
    Case {
        name: "no-sqlx-data",
        removed_file: Some(".sqlx"),
        database_url: None,
        // The macro found no query data and no URL.
        expected_error: Some("run `cargo sqlx prepare` to update the query cache"),
    },
    Case {
        name: "no-sqlx-toml",
        removed_file: Some("sqlx.toml"),
        database_url: Some(CLOSED_PORT_URL),
        // The macro used DATABASE_URL and tried to connect to the closed port.
        expected_error: Some("error communicating with database"),
    },
];

/// The builds of QA-12, step 5, for the SQLite store. The URL of the application
/// points to a database file that SQLite cannot open.
pub const SQLITE_CASES: [Case; 4] = [
    Case {
        name: "sqlite-no-database-url",
        removed_file: None,
        database_url: None,
        expected_error: None,
    },
    Case {
        name: "sqlite-database-url-to-a-missing-file",
        removed_file: None,
        database_url: Some(SQLITE_MISSING_FILE_URL),
        expected_error: None,
    },
    Case {
        name: "sqlite-no-sqlx-data",
        removed_file: Some(".sqlx"),
        database_url: None,
        // The macro found no query data and no URL.
        expected_error: Some("run `cargo sqlx prepare` to update the query cache"),
    },
    Case {
        name: "sqlite-no-sqlx-toml",
        removed_file: Some("sqlx.toml"),
        database_url: Some(SQLITE_MISSING_FILE_URL),
        // The macro used DATABASE_URL and tried to open the missing file.
        expected_error: Some("unable to open database file"),
    },
];

/// Tells if the result of a build is the result that the case expects. A build that
/// must fail is correct only if its error output contains the expected error of the
/// sqlx macro. Thus a failed download or a different compile error is not a proof.
#[must_use]
pub fn outcome_is_correct(case: &Case, passed: bool, error_output: &str) -> bool {
    match case.expected_error {
        None => passed,
        Some(expected) => !passed && error_output.contains(expected),
    }
}

/// The variables that the sqlx macros read, other than `DATABASE_URL`. The build of an
/// application does not set them.
const MACRO_VARIABLES: [&str; 4] = [
    "PQAUTH_SQLX_POSTGRES_URL",
    "PQAUTH_SQLX_SQLITE_URL",
    "SQLX_OFFLINE",
    "SQLX_OFFLINE_DIR",
];

/// Gives the path of the file that `cargo package --target-dir target` writes.
#[must_use]
pub fn package_file(target: &Path, version: &str) -> PathBuf {
    crate_file(target, PACKAGE, version)
}

/// Gives the path of the file of the packed crate `name`.
#[must_use]
pub fn crate_file(target: &Path, name: &str, version: &str) -> PathBuf {
    target
        .join("package")
        .join(format!("{name}-{version}.crate"))
}

/// Gives the arguments of `cargo package`: the store crate and each internal dependency.
///
/// With `--exclude-lockfile`, cargo does not resolve the dependencies of a packed crate.
/// Thus a dev-dependency on `pqauth-testkit`, which is not on crates.io, does not stop it.
#[must_use]
pub fn package_args() -> Vec<&'static str> {
    package_args_for(PACKAGE)
}

/// Gives the arguments of `cargo package` for the store crate `package`.
#[must_use]
pub fn package_args_for(package: &'static str) -> Vec<&'static str> {
    [package]
        .into_iter()
        .chain(INTERNAL_DEPENDENCIES)
        .flat_map(|name| ["--package", name])
        .chain(["--exclude-lockfile"])
        .collect()
}

/// Gives the manifest of the sample application. The application is next to the
/// extracted crate, and it is its own workspace.
#[must_use]
pub fn sample_manifest(version: &str) -> String {
    sample_manifest_for(PACKAGE, version)
}

/// Gives the manifest of the sample application of the store crate `package`.
/// The application enables the features credentials, passwordless, two-factor, oauth-client,
/// tokens, api-keys, organizations, admin, oauth-provider and passkeys of the store. Thus the build also
/// examines the `.sqlx` data of their statements (STO-2, STO-18).
#[must_use]
pub fn sample_manifest_for(package: &str, version: &str) -> String {
    let patches: Vec<String> = INTERNAL_DEPENDENCIES
        .iter()
        .map(|name| format!("{name} = {{ path = \"../{name}-{version}\" }}\n"))
        .collect();
    let patches = patches.concat();
    format!(
        "[package]\n\
         name = \"sample-application\"\n\
         version = \"0.0.0\"\n\
         edition = \"2024\"\n\
         publish = false\n\
         \n\
         [workspace]\n\
         \n\
         [features]\n\
         default = [\"{package}/credentials\", \"{package}/passwordless\", \"{package}/two-factor\", \"{package}/oauth-client\", \"{package}/tokens\", \"{package}/api-keys\", \"{package}/organizations\", \"{package}/admin\", \"{package}/oauth-provider\", \"{package}/passkeys\"]\n\
         \n\
         [dependencies]\n\
         {package} = {{ path = \"../{package}-{version}\" }}\n\
         \n\
         [patch.crates-io]\n{patches}"
    )
}

/// The source of the sample application.
pub const SAMPLE_MAIN: &str =
    "fn main() {\n    let _ = pqauth_store_postgres::counter_increment;\n}\n";

/// The source of the sample application of the SQLite store.
pub const SQLITE_SAMPLE_MAIN: &str =
    "fn main() {\n    let _ = pqauth_store_sqlite::counter_increment;\n}\n";

/// Gives the build command of the sample application in `app` for one case.
#[must_use]
pub fn build_command(cargo: &OsStr, case: &Case, app: &Path, target: &Path) -> Command {
    let mut command = Command::new(cargo);
    command
        .arg("build")
        .current_dir(app)
        .env("CARGO_TARGET_DIR", target);
    for variable in MACRO_VARIABLES {
        command.env_remove(variable);
    }
    match case.database_url {
        Some(url) => command.env("DATABASE_URL", url),
        None => command.env_remove("DATABASE_URL"),
    };
    command
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use std::path::Path;

    #[test]
    fn qa_12_the_check_packs_the_postgres_store_and_the_sqlite_store() {
        let packages: Vec<_> = STORES.iter().map(|store| store.package).collect();
        assert_eq!(packages, ["pqauth-store-postgres", "pqauth-store-sqlite"]);
        let [postgres, sqlite] = &STORES;
        assert_eq!(postgres.sample_main, SAMPLE_MAIN);
        assert!(std::ptr::eq(postgres.cases, &CASES));
        assert!(
            sqlite
                .sample_main
                .contains("pqauth_store_sqlite::counter_increment")
        );
    }

    #[test]
    fn qa_12_the_sqlite_store_has_the_same_four_builds_with_a_sqlite_url() {
        let cases: Vec<_> = SQLITE_CASES
            .iter()
            .map(|case| (case.removed_file, case.database_url, case.expected_error))
            .collect();
        assert_eq!(
            cases,
            vec![
                (None, None, None),
                (None, Some(SQLITE_MISSING_FILE_URL), None),
                (
                    Some(".sqlx"),
                    None,
                    Some("run `cargo sqlx prepare` to update the query cache")
                ),
                (
                    Some("sqlx.toml"),
                    Some(SQLITE_MISSING_FILE_URL),
                    Some("unable to open database file")
                ),
            ]
        );
        assert!(SQLITE_MISSING_FILE_URL.starts_with("sqlite://"));
        let names: Vec<_> = SQLITE_CASES.iter().map(|case| case.name).collect();
        let mut unique = names.clone();
        unique.dedup();
        assert_eq!(names, unique);
    }

    #[test]
    fn qa_12_the_sample_application_of_the_sqlite_store_depends_on_its_extracted_crate() {
        let manifest = sample_manifest_for("pqauth-store-sqlite", "0.0.0");
        assert!(
            manifest.contains("pqauth-store-sqlite = { path = \"../pqauth-store-sqlite-0.0.0\" }")
        );
        assert!(!manifest.contains("pqauth-store-postgres"));
        assert_eq!(
            sample_manifest_for(PACKAGE, "0.0.0"),
            sample_manifest("0.0.0")
        );
        let args = package_args_for("pqauth-store-sqlite");
        assert_eq!(
            args.get(..2),
            Some(["--package", "pqauth-store-sqlite"].as_slice())
        );
        assert_eq!(args.get(2..), package_args().get(2..));
    }

    #[test]
    fn qa_12_each_build_also_removes_the_variable_of_the_sqlite_macros() {
        let command = build_command(
            OsStr::new("cargo"),
            &SQLITE_CASES[0],
            Path::new("/r/app"),
            Path::new("/r/target"),
        );
        let envs: Vec<_> = command.get_envs().collect();
        assert!(envs.contains(&(OsStr::new("PQAUTH_SQLX_SQLITE_URL"), None)));
    }

    #[test]
    fn qa_12_the_two_application_builds_pass_and_the_builds_without_a_file_fail() {
        let cases: Vec<_> = CASES
            .iter()
            .map(|case| (case.removed_file, case.database_url, case.expected_error))
            .collect();
        assert_eq!(
            cases,
            vec![
                (None, None, None),
                (None, Some("postgres://127.0.0.1:1/x"), None),
                (
                    Some(".sqlx"),
                    None,
                    Some("run `cargo sqlx prepare` to update the query cache")
                ),
                (
                    Some("sqlx.toml"),
                    Some("postgres://127.0.0.1:1/x"),
                    Some("error communicating with database")
                ),
            ]
        );
    }

    const NO_DATA_OUTPUT: &str = "error: set `DATABASE_URL` to use query macros online, \
        or run `cargo sqlx prepare` to update the query cache\n  --> src/lib.rs:25:15\n";
    const CONNECTION_OUTPUT: &str = "error: error communicating with database: \
        Connection refused (os error 111)\n  --> src/lib.rs:25:15\n";
    const OTHER_OUTPUT: &str = "error: failed to download `sqlx v0.9.1`\n";

    #[test]
    fn qa_12_a_build_that_must_fail_is_correct_only_with_the_expected_sqlx_error() {
        let [_, _, no_data, no_toml] = &CASES;
        assert!(outcome_is_correct(no_data, false, NO_DATA_OUTPUT));
        assert!(outcome_is_correct(no_toml, false, CONNECTION_OUTPUT));
        assert!(!outcome_is_correct(no_data, false, OTHER_OUTPUT));
        assert!(!outcome_is_correct(no_toml, false, OTHER_OUTPUT));
        assert!(!outcome_is_correct(no_data, false, CONNECTION_OUTPUT));
        assert!(!outcome_is_correct(no_toml, false, NO_DATA_OUTPUT));
        assert!(!outcome_is_correct(no_data, true, NO_DATA_OUTPUT));
    }

    #[test]
    fn qa_12_a_build_that_must_pass_is_correct_only_when_it_passes() {
        let [no_url, closed_port, _, _] = &CASES;
        assert!(outcome_is_correct(no_url, true, ""));
        assert!(outcome_is_correct(closed_port, true, ""));
        assert!(!outcome_is_correct(no_url, false, NO_DATA_OUTPUT));
        assert!(!outcome_is_correct(closed_port, false, CONNECTION_OUTPUT));
    }

    #[test]
    fn qa_12_each_build_removes_the_macro_variables_and_sets_only_the_url_of_the_case() {
        for case in &CASES {
            let command = build_command(
                OsStr::new("cargo"),
                case,
                Path::new("/r/app"),
                Path::new("/r/target"),
            );
            let envs: Vec<_> = command.get_envs().collect();
            for variable in [
                "PQAUTH_SQLX_POSTGRES_URL",
                "SQLX_OFFLINE",
                "SQLX_OFFLINE_DIR",
            ] {
                assert!(envs.contains(&(OsStr::new(variable), None)), "{variable}");
            }
            let url = case.database_url.map(OsStr::new);
            assert!(envs.contains(&(OsStr::new("DATABASE_URL"), url)));
            assert!(envs.contains(&(
                OsStr::new("CARGO_TARGET_DIR"),
                Some(OsStr::new("/r/target"))
            )));
            assert_eq!(command.get_current_dir(), Some(Path::new("/r/app")));
            let args: Vec<_> = command.get_args().collect();
            assert_eq!(args, ["build"]);
        }
    }

    #[test]
    fn qa_12_the_sample_application_depends_on_the_extracted_crate_by_path() {
        let manifest = sample_manifest("0.0.0");
        assert!(manifest.contains("\n[workspace]\n"));
        assert!(
            manifest
                .contains("pqauth-store-postgres = { path = \"../pqauth-store-postgres-0.0.0\" }")
        );
    }

    #[test]
    fn qa_12_the_sample_application_patches_each_internal_dependency_to_its_packed_crate() {
        let manifest = sample_manifest("0.0.0");
        assert!(manifest.contains("\n[patch.crates-io]\n"));
        for name in INTERNAL_DEPENDENCIES {
            assert!(
                manifest.contains(&format!("{name} = {{ path = \"../{name}-0.0.0\" }}")),
                "{name}"
            );
        }
        assert!(INTERNAL_DEPENDENCIES.contains(&"pqauth-core"));
        // A test crate never comes into the build of an application (QA-13).
        assert!(!manifest.contains("pqauth-testkit"));
    }

    #[test]
    fn sto_2_the_sample_application_enables_the_credentials_feature_of_the_store() {
        for package in [PACKAGE, SQLITE_PACKAGE] {
            let manifest = sample_manifest_for(package, "0.0.0");
            assert!(
                manifest.contains(&format!(
                    "\n[features]\ndefault = [\"{package}/credentials\""
                )),
                "{package}"
            );
        }
    }

    #[test]
    fn qa_12_the_check_packs_the_credentials_feature_that_the_stores_use() {
        assert!(INTERNAL_DEPENDENCIES.contains(&"pqauth-credentials"));
    }

    #[test]
    fn sto_2_the_sample_application_enables_the_two_factor_feature_of_the_store() {
        assert!(INTERNAL_DEPENDENCIES.contains(&"pqauth-two-factor"));
        assert!(INTERNAL_DEPENDENCIES.contains(&"pqauth-oauth-client"));
        assert!(INTERNAL_DEPENDENCIES.contains(&"pqauth-tokens"));
        assert!(INTERNAL_DEPENDENCIES.contains(&"pqauth-api-keys"));
        assert!(INTERNAL_DEPENDENCIES.contains(&"pqauth-organizations"));
        assert!(INTERNAL_DEPENDENCIES.contains(&"pqauth-admin"));
        assert!(INTERNAL_DEPENDENCIES.contains(&"pqauth-oauth-provider"));
        for package in [PACKAGE, SQLITE_PACKAGE] {
            let manifest = sample_manifest_for(package, "0.0.0");
            assert!(
                manifest.contains(&format!(
                    "\n[features]\ndefault = [\"{package}/credentials\", \"{package}/passwordless\", \"{package}/two-factor\", \"{package}/oauth-client\", \"{package}/tokens\", \"{package}/api-keys\", \"{package}/organizations\", \"{package}/admin\", \"{package}/oauth-provider\", \"{package}/passkeys\"]\n"
                )),
                "{package}"
            );
        }
    }

    #[test]
    fn qa_12_the_check_packs_the_passkeys_feature_that_the_stores_use() {
        assert!(INTERNAL_DEPENDENCIES.contains(&"pqauth-passkeys"));
    }

    #[test]
    fn qa_12_the_check_packs_the_passwordless_feature_that_the_stores_use() {
        assert!(INTERNAL_DEPENDENCIES.contains(&"pqauth-passwordless"));
    }

    #[test]
    fn qa_12_cargo_package_packs_the_store_crate_and_each_internal_dependency() {
        let args = package_args();
        assert_eq!(args.len(), 2 * (1 + INTERNAL_DEPENDENCIES.len()) + 1);
        assert_eq!(args.last(), Some(&"--exclude-lockfile"));
        for name in [PACKAGE].iter().chain(INTERNAL_DEPENDENCIES.iter()) {
            assert!(
                args.windows(2).any(|pair| pair == ["--package", *name]),
                "{name}"
            );
        }
        assert_eq!(
            crate_file(Path::new("/r/target"), "pqauth-core", "0.0.0"),
            Path::new("/r/target/package/pqauth-core-0.0.0.crate")
        );
    }

    #[test]
    fn qa_12_cargo_package_writes_the_crate_file_in_the_package_directory() {
        assert_eq!(
            package_file(Path::new("/r/target"), "0.0.0"),
            Path::new("/r/target/package/pqauth-store-postgres-0.0.0.crate")
        );
    }
}
