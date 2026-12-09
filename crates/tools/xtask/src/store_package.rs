//! The build of a packed store crate, as an application does it (QA-12, STO-18).
//!
//! `cargo xtask check-store-package` packs the store crate with `cargo package`. For
//! each [`Case`], it extracts the crate into a new directory outside the workspace and
//! builds a sample application that depends on the extracted crate by path.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The store crate that the check packs.
pub const PACKAGE: &str = "pqauth-store-postgres";

/// A database URL that points to a closed port.
pub const CLOSED_PORT_URL: &str = "postgres://127.0.0.1:1/x";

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
const MACRO_VARIABLES: [&str; 3] = [
    "PQAUTH_SQLX_POSTGRES_URL",
    "SQLX_OFFLINE",
    "SQLX_OFFLINE_DIR",
];

/// Gives the path of the file that `cargo package --target-dir target` writes.
#[must_use]
pub fn package_file(target: &Path, version: &str) -> PathBuf {
    target
        .join("package")
        .join(format!("{PACKAGE}-{version}.crate"))
}

/// Gives the manifest of the sample application. The application is next to the
/// extracted crate, and it is its own workspace.
#[must_use]
pub fn sample_manifest(version: &str) -> String {
    format!(
        "[package]\n\
         name = \"sample-application\"\n\
         version = \"0.0.0\"\n\
         edition = \"2024\"\n\
         publish = false\n\
         \n\
         [workspace]\n\
         \n\
         [dependencies]\n\
         {PACKAGE} = {{ path = \"../{PACKAGE}-{version}\" }}\n"
    )
}

/// The source of the sample application.
pub const SAMPLE_MAIN: &str =
    "fn main() {\n    let _ = pqauth_store_postgres::counter_increment;\n}\n";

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
    fn qa_12_cargo_package_writes_the_crate_file_in_the_package_directory() {
        assert_eq!(
            package_file(Path::new("/r/target"), "0.0.0"),
            Path::new("/r/target/package/pqauth-store-postgres-0.0.0.crate")
        );
    }
}
