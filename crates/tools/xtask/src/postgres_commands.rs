//! The commands `cargo xtask test` and `cargo xtask db prepare` (QA-16, STO-18).
//!
//! `db prepare` also writes the `.sqlx` data of the SQLite store. SQLite has no server.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use xtask::postgres::{self, Server};
use xtask::sqlite;

/// Runs a Postgres command if the arguments name one. Gives `None` for other commands.
pub(crate) fn dispatch() -> Option<ExitCode> {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [command, forwarded @ ..] if command == "test" => Some(test(forwarded)),
        [command, sub] if command == "db" && sub == "prepare" => {
            let postgres = db_prepare();
            let sqlite = sqlite_prepare();
            Some(if postgres == ExitCode::SUCCESS {
                sqlite
            } else {
                postgres
            })
        }
        _ => None,
    }
}

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn cargo() -> OsString {
    std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into())
}

/// Finds the binaries, starts a server, deletes the stale runs and prepares the template.
fn start_prepared_server() -> Result<Server, postgres::Error> {
    let binaries = postgres::find_binaries(
        std::env::var_os(postgres::BIN_VARIABLE).as_deref(),
        std::env::var_os("PATH").as_deref(),
    )?;
    let root = std::env::temp_dir();
    let server = Server::start(&binaries, &root)?;
    // The owner of the new run directory is the user of this process.
    let uid = std::fs::symlink_metadata(server.directory())
        .map(|metadata| std::os::unix::fs::MetadataExt::uid(&metadata))
        .map_err(|source| postgres::Error::Io {
            step: format!("read the owner of {}", server.directory().display()),
            source,
        })?;
    for removed in postgres::clean_stale_runs(&binaries, &root, uid) {
        eprintln!("xtask: deleted the stale run {}", removed.display());
    }
    server.prepare_template(&postgres::migration_directories(&workspace()))?;
    Ok(server)
}

fn exit_code(command: &str, status: std::io::Result<std::process::ExitStatus>) -> ExitCode {
    match status {
        Ok(status) if status.success() => ExitCode::SUCCESS,
        Ok(status) => {
            eprintln!("xtask: {command} failed: {status}");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("xtask: {command} did not start: {error}");
            ExitCode::FAILURE
        }
    }
}

/// `cargo xtask test`: starts a server, runs `cargo test` with the URL of the server,
/// then stops the server and deletes its directory, also when a test fails (QA-16).
fn test(forwarded: &[OsString]) -> ExitCode {
    let args = postgres::cargo_test_args(forwarded);
    if std::env::var_os(postgres::URL_VARIABLE).is_some() {
        eprintln!(
            "xtask test: {} is set, thus the xtask starts no server",
            postgres::URL_VARIABLE
        );
        return exit_code("cargo test", Command::new(cargo()).args(args).status());
    }
    let server = match start_prepared_server() {
        Ok(server) => server,
        Err(error) => {
            eprintln!("xtask test: {error}");
            return ExitCode::FAILURE;
        }
    };
    let status = Command::new(cargo())
        .args(args)
        .env(postgres::URL_VARIABLE, server.url("postgres"))
        .status();
    let code = exit_code("cargo test", status);
    if let Err(error) = server.stop() {
        eprintln!("xtask test: {error}");
        return ExitCode::FAILURE;
    }
    code
}

/// `cargo xtask db prepare`: starts a server, applies the migrations, and writes the
/// `.sqlx` data of each store crate with `cargo sqlx prepare` (STO-18).
fn db_prepare() -> ExitCode {
    let server = match start_prepared_server() {
        Ok(server) => server,
        Err(error) => {
            eprintln!("xtask db prepare: {error}");
            return ExitCode::FAILURE;
        }
    };
    let crates = postgres::prepare_crates(&workspace());
    if crates.is_empty() {
        eprintln!("xtask db prepare: no store crate uses the checked macros of sqlx yet");
    }
    let mut code = ExitCode::SUCCESS;
    for directory in crates {
        let status = Command::new(cargo())
            .args(postgres::prepare_args())
            .current_dir(&directory)
            .env(
                "PQAUTH_SQLX_POSTGRES_URL",
                server.url(postgres::TEMPLATE_DATABASE),
            )
            .status();
        if exit_code("cargo sqlx prepare", status) != ExitCode::SUCCESS {
            code = ExitCode::FAILURE;
        }
    }
    if let Err(error) = server.stop() {
        eprintln!("xtask db prepare: {error}");
        return ExitCode::FAILURE;
    }
    code
}

/// Makes a SQLite database file in a new directory, applies the migrations, and writes
/// the `.sqlx` data of each SQLite store crate (STO-18).
fn sqlite_prepare() -> ExitCode {
    let directory =
        std::env::temp_dir().join(format!("pqauth-sqlite-prepare-{}", std::process::id()));
    // `create_dir` fails if the directory exists. Thus the command uses a new directory.
    if let Err(error) = std::fs::create_dir(&directory) {
        eprintln!("xtask db prepare: create {}: {error}", directory.display());
        return ExitCode::FAILURE;
    }
    let url = sqlite::database_url(&directory.join("prepare.db"));
    let mut code = ExitCode::SUCCESS;
    // `cargo sqlx migrate run` reads one directory. Thus the command joins the
    // directories of the kernel and of each feature first (STO-7).
    let source = directory.join("migrations");
    if let Err(error) =
        sqlite::join_migrations(&sqlite::migration_directories(&workspace()), &source)
    {
        eprintln!("xtask db prepare: join the migrations: {error}");
        let _ = std::fs::remove_dir_all(&directory);
        return ExitCode::FAILURE;
    }
    let status = Command::new(cargo())
        .args(sqlite::migrate_args(&url, &source))
        .status();
    if exit_code("cargo sqlx migrate run", status) != ExitCode::SUCCESS {
        code = ExitCode::FAILURE;
    }
    if code == ExitCode::SUCCESS {
        for crate_directory in sqlite::prepare_crates(&workspace()) {
            let status = Command::new(cargo())
                .args(postgres::prepare_args())
                .current_dir(&crate_directory)
                .env(sqlite::URL_VARIABLE, &url)
                .status();
            if exit_code("cargo sqlx prepare", status) != ExitCode::SUCCESS {
                code = ExitCode::FAILURE;
            }
        }
    }
    let _ = std::fs::remove_dir_all(&directory);
    code
}
