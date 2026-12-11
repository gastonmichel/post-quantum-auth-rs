//! The command `cargo xtask check-store-package` (QA-12, STO-18).

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use xtask::store_package::{self, Case, STORES, Store};

/// Runs the check if the arguments name it. Gives `None` for other commands.
pub(crate) fn dispatch() -> Option<ExitCode> {
    (std::env::args_os().nth(1).as_deref() == Some("check-store-package".as_ref()))
        .then(check_store_package)
}

fn cargo() -> OsString {
    std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into())
}

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn step(name: &str, result: std::io::Result<()>) -> Result<(), String> {
    result.map_err(|error| format!("{name}: {error}"))
}

fn run(name: &str, command: &mut Command) -> Result<(), String> {
    match command.status() {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(format!("{name} failed: {status}")),
        Err(error) => Err(format!("{name} did not start: {error}")),
    }
}

/// Extracts the crate into a new directory for one case, and builds the sample
/// application. Gives the result of the build and its error output.
fn build_case(
    root: &Path,
    crate_file: &Path,
    store: &Store,
    case: &Case,
) -> Result<(bool, String), String> {
    let version = env!("CARGO_PKG_VERSION");
    let directory = root.join(case.name);
    let app = directory.join("app");
    step(
        "create the case directory",
        std::fs::create_dir_all(app.join("src")),
    )?;
    for file in [crate_file.to_path_buf()].into_iter().chain(
        store_package::INTERNAL_DEPENDENCIES
            .iter()
            .map(|name| store_package::crate_file(&root.join("package-target"), name, version)),
    ) {
        run(
            "tar",
            Command::new("tar")
                .arg("-xzf")
                .arg(file)
                .arg("-C")
                .arg(&directory),
        )?;
    }
    if let Some(removed) = case.removed_file {
        let path = directory
            .join(format!("{}-{version}", store.package))
            .join(removed);
        let removal = if path.is_dir() {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        };
        step(&format!("delete {}", path.display()), removal)?;
    }
    step(
        "write the manifest",
        std::fs::write(
            app.join("Cargo.toml"),
            store_package::sample_manifest_for(store.package, version),
        ),
    )?;
    step(
        "write main.rs",
        std::fs::write(app.join("src/main.rs"), store.sample_main),
    )?;
    // The same versions as the workspace. Cargo adds the sample application to it.
    step(
        "copy Cargo.lock",
        std::fs::copy(workspace().join("Cargo.lock"), app.join("Cargo.lock")).map(drop),
    )?;
    let output = store_package::build_command(&cargo(), case, &app, &root.join("target"))
        .output()
        .map_err(|error| format!("cargo build did not start: {error}"))?;
    Ok((
        output.status.success(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    ))
}

fn check(root: &Path) -> Result<bool, String> {
    let mut all_correct = true;
    for store in &STORES {
        all_correct &= check_store(root, store)?;
    }
    Ok(all_correct)
}

fn check_store(root: &Path, store: &Store) -> Result<bool, String> {
    let package_target = root.join("package-target");
    run(
        "cargo package",
        Command::new(cargo())
            .arg("package")
            .args(store_package::package_args_for(store.package))
            .args(["--no-verify", "--allow-dirty", "--locked", "--target-dir"])
            .arg(&package_target)
            .current_dir(workspace()),
    )?;
    let crate_file =
        store_package::crate_file(&package_target, store.package, env!("CARGO_PKG_VERSION"));
    let mut all_correct = true;
    for case in store.cases {
        let (passed, errors) = build_case(root, &crate_file, store, case)?;
        let correct = store_package::outcome_is_correct(case, passed, &errors);
        let expected = case
            .expected_error
            .map_or("pass".to_owned(), |error| format!("fail with \"{error}\""));
        let result = if passed { "passed" } else { "failed" };
        let verdict = if correct { "correct" } else { "INCORRECT" };
        eprintln!(
            "check-store-package: {}: the build {result}, it must {expected}: {verdict}",
            case.name
        );
        if !passed {
            eprintln!("{errors}");
        }
        all_correct &= correct;
    }
    Ok(all_correct)
}

/// `cargo xtask check-store-package`: packs each store crate of [`STORES`], and builds a
/// sample application from the packed files for each case of the store (QA-12, step 5).
fn check_store_package() -> ExitCode {
    let root = std::env::temp_dir().join(format!("pqauth-store-package-{}", std::process::id()));
    // `create_dir` fails if the directory exists. Thus the check uses a new directory.
    if let Err(error) = std::fs::create_dir(&root) {
        eprintln!("check-store-package: create {}: {error}", root.display());
        return ExitCode::FAILURE;
    }
    let result = check(&root);
    let _ = std::fs::remove_dir_all(&root);
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("check-store-package: {error}");
            ExitCode::FAILURE
        }
    }
}
