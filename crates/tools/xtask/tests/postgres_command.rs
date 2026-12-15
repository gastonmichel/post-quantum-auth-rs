//! Tests of `cargo xtask test` and `cargo xtask db prepare` with the real binaries (QA-16).
//!
//! Each test runs the xtask binary with a fake `cargo` in the variable `CARGO`. The fake
//! prints the URL that it gets and its arguments, then it waits for an exit code on its
//! input. Thus the test controls the time of each step, with no sleep.
//!
//! These tests do not skip. Run them in the Nix flake shell: `scripts/dev.sh cargo test`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use xtask::postgres::{self, Binaries};

const FAKE_CARGO: &str = "#!/bin/sh\n\
    printf '%s|%s\\n' \"$PQAUTH_TEST_POSTGRES_URL\" \"$*\"\n\
    read -r code\n\
    exit \"${code:-1}\"\n";

fn binaries() -> Binaries {
    postgres::find_binaries(
        std::env::var_os(postgres::BIN_VARIABLE).as_deref(),
        std::env::var_os("PATH").as_deref(),
    )
    .unwrap_or_else(|error| panic!("{error}"))
}

/// Makes a new empty root directory for one test, with mode 0700 and the fake `cargo`
/// in it. The xtask gets the root as its temporary directory.
fn root(name: &str) -> PathBuf {
    use std::os::unix::fs::DirBuilderExt;
    static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let counter = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("xtask-cmd-{name}-{}-{counter}", std::process::id()));
    // `create` fails if the directory exists. Thus the test never uses a directory
    // that a different user made first.
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .unwrap_or_else(|error| panic!("cannot create {}: {error}", dir.display()));
    // A `sh` child writes the fake `cargo`. If the test process opened it for writing, a
    // parallel test that forks at that time gives its child a copy of the descriptor.
    // Then the execution of the fake fails with "Text file busy" (ETXTBSY).
    let status = Command::new("sh")
        .args([
            "-c",
            r#"set -C && umask 077 && printf '%s' "$2" > "$1" && chmod 700 "$1""#,
        ])
        .arg("sh")
        .arg(dir.join("fake-cargo"))
        .arg(FAKE_CARGO)
        .status()
        .unwrap();
    assert!(status.success(), "cannot write the fake cargo");
    dir
}

fn xtask(root: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_xtask"));
    command
        .args(args)
        .env("CARGO", root.join("fake-cargo"))
        .env("TMPDIR", root)
        .env_remove(postgres::URL_VARIABLE)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    command
}

/// A run of `cargo xtask test` that waits in the fake `cargo`.
struct Run {
    child: Child,
    stdout: BufReader<ChildStdout>,
}

impl Run {
    fn start(root: &Path) -> Self {
        let mut child = xtask(root, &["test"]).spawn().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self { child, stdout }
    }

    /// Reads the URL and the arguments that the fake `cargo` got.
    fn read_line(&mut self) -> (String, String) {
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        let (url, args) = line.trim_end().split_once('|').unwrap();
        (url.to_owned(), args.to_owned())
    }

    /// Gives the exit code to the fake `cargo`, and tells if the xtask succeeded.
    fn finish(mut self, code: u8) -> bool {
        let mut stdin = self.child.stdin.take().unwrap();
        writeln!(stdin, "{code}").unwrap();
        drop(stdin);
        self.child.wait().unwrap().success()
    }
}

fn run_directories(root: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with(postgres::RUN_PREFIX))
        })
        .collect()
}

/// Tells if `psql` can run one statement on the database of the URL.
fn psql(binaries: &Binaries, url: &str, statement: &str) -> bool {
    Command::new(binaries.program("psql"))
        .args([
            "-X",
            "-q",
            "-v",
            "ON_ERROR_STOP=1",
            "-d",
            url,
            "-c",
            statement,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success()
}

#[test]
fn qa_16_cargo_xtask_test_gives_the_url_to_the_tests_and_deletes_the_run() {
    let binaries = binaries();
    let root = root("pass");
    let mut run = Run::start(&root);
    let (url, args) = run.read_line();
    assert_eq!(args, "test --workspace");
    assert_eq!(run_directories(&root).len(), 1);
    assert!(psql(&binaries, &url, "SELECT 1"));
    let template = url.replacen(
        "/postgres?",
        &format!("/{}?", postgres::TEMPLATE_DATABASE),
        1,
    );
    assert!(psql(&binaries, &template, "SELECT 1"));
    assert!(run.finish(0));
    assert_eq!(run_directories(&root), Vec::<PathBuf>::new());
    assert!(!psql(&binaries, &url, "SELECT 1"));
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn qa_16_a_failed_test_run_stops_the_server_and_deletes_its_directory() {
    let binaries = binaries();
    let root = root("fail");
    let mut run = Run::start(&root);
    let (url, _) = run.read_line();
    assert!(!run.finish(3));
    assert_eq!(run_directories(&root), Vec::<PathBuf>::new());
    assert!(!psql(&binaries, &url, "SELECT 1"));
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn qa_16_two_test_runs_at_the_same_time_do_not_conflict() {
    let binaries = binaries();
    let root = root("two-runs");
    let mut first = Run::start(&root);
    let mut second = Run::start(&root);
    let (first_url, _) = first.read_line();
    let (second_url, _) = second.read_line();
    // The two servers run at the same time, in the same temporary directory.
    assert_ne!(first_url, second_url);
    assert_eq!(run_directories(&root).len(), 2);
    for url in [&first_url, &second_url] {
        assert!(psql(&binaries, url, "CREATE DATABASE qa_16_same_name"));
    }
    assert!(first.finish(0));
    assert!(psql(&binaries, &second_url, "SELECT 1"));
    assert!(second.finish(0));
    assert_eq!(run_directories(&root), Vec::<PathBuf>::new());
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn qa_16_the_next_run_cleans_a_killed_run() {
    let binaries = binaries();
    let root = root("killed");
    let mut killed = Run::start(&root);
    let (killed_url, _) = killed.read_line();
    let killed_directory = run_directories(&root).pop().unwrap();
    killed.child.kill().unwrap();
    killed.child.wait().unwrap();
    // A killed run cannot stop its server.
    assert!(psql(&binaries, &killed_url, "SELECT 1"));
    assert!(killed_directory.exists());
    drop(killed);

    let mut next = Run::start(&root);
    next.read_line();
    assert!(!killed_directory.exists());
    assert!(!psql(&binaries, &killed_url, "SELECT 1"));
    assert!(next.finish(0));
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn qa_16_a_url_that_the_contributor_sets_starts_no_server() {
    let root = root("set-url");
    let given = "postgresql:///other?host=%2Fsomewhere";
    let mut child = xtask(&root, &["test", "-p", "xtask"])
        .env(postgres::URL_VARIABLE, given)
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line.trim_end(), format!("{given}|test -p xtask"));
    assert_eq!(run_directories(&root), Vec::<PathBuf>::new());
    writeln!(child.stdin.take().unwrap(), "0").unwrap();
    assert!(child.wait().unwrap().success());
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn qa_16_without_binaries_cargo_xtask_test_names_the_nix_flake() {
    let root = root("no-binary");
    let empty = root.join("empty");
    std::fs::create_dir(&empty).unwrap();
    let output = xtask(&root, &["test"])
        .env("PATH", &empty)
        .env_remove(postgres::BIN_VARIABLE)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("scripts/dev.sh cargo xtask test"));
    assert_eq!(run_directories(&root), Vec::<PathBuf>::new());
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn sto_18_db_prepare_starts_a_server_and_deletes_it_after_the_preparation() {
    let root = root("prepare");
    let mut child = xtask(&root, &["db", "prepare"]).spawn().unwrap();
    // The fake `cargo` gets the exit code 0 for the Postgres store, and for the two
    // steps of the SQLite store: the migrations and the preparation.
    writeln!(child.stdin.take().unwrap(), "0\n0\n0").unwrap();
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{stdout}");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 3, "{stdout}");
    assert!(
        lines[0].ends_with("|sqlx prepare -- --all-features"),
        "{stdout}"
    );
    assert!(
        lines[1].contains("|sqlx migrate run --database-url sqlite://"),
        "{stdout}"
    );
    assert!(
        lines[1].ends_with("/migrations") && lines[1].contains("pqauth-sqlite-prepare-"),
        "{stdout}"
    );
    assert!(
        lines[2].ends_with("|sqlx prepare -- --all-features"),
        "{stdout}"
    );
    assert_eq!(run_directories(&root), Vec::<PathBuf>::new());
    // The SQLite step deletes its directory.
    let left: Vec<_> = std::fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name.to_string_lossy().starts_with("pqauth-sqlite-prepare-"))
        .collect();
    assert_eq!(left, Vec::<std::ffi::OsString>::new());
    std::fs::remove_dir_all(&root).unwrap();
}
