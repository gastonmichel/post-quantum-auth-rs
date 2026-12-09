//! Tests of the Postgres server of the xtask with the real binaries (QA-16).
//!
//! These tests do not skip. If the binaries are not on `PATH` and `PQAUTH_PG_BIN` is not
//! set, they fail. Run them in the Nix flake shell: `nix develop path:. -c cargo test`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::Command;
use xtask::postgres::{self, Binaries, Server};

fn binaries() -> Binaries {
    postgres::find_binaries(
        std::env::var_os(postgres::BIN_VARIABLE).as_deref(),
        std::env::var_os("PATH").as_deref(),
    )
    .unwrap_or_else(|error| panic!("{error}"))
}

/// Makes a new empty root directory for one test, with mode 0700.
fn root(name: &str) -> PathBuf {
    use std::os::unix::fs::DirBuilderExt;
    static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let counter = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("xtask-{name}-{}-{counter}", std::process::id()));
    // `create` fails if the directory exists. Thus the test never uses a directory
    // that a different user made first.
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .unwrap_or_else(|error| panic!("cannot create {}: {error}", dir.display()));
    dir
}

/// Runs one statement with `psql` and gives the output with no header.
fn query(binaries: &Binaries, url: &str, statement: &str) -> String {
    let output = Command::new(binaries.program("psql"))
        .args([
            "-X",
            "-q",
            "-t",
            "-A",
            "-v",
            "ON_ERROR_STOP=1",
            "-d",
            url,
            "-c",
        ])
        .arg(statement)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "psql failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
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

#[test]
fn qa_16_the_server_starts_and_stops_with_no_container_and_no_tcp_port() {
    let binaries = binaries();
    let root = root("start-stop");
    let server = Server::start(&binaries, &root).unwrap();
    let directory = server.directory().to_owned();
    let url = server.url("postgres");
    assert_eq!(query(&binaries, &url, "SHOW listen_addresses"), "");
    assert_eq!(query(&binaries, &url, "SHOW fsync"), "off");
    assert_eq!(query(&binaries, &url, "SHOW synchronous_commit"), "off");
    assert_eq!(query(&binaries, &url, "SHOW full_page_writes"), "off");
    assert_eq!(
        query(&binaries, &url, "SHOW unix_socket_directories"),
        directory.to_string_lossy()
    );
    server.stop().unwrap();
    assert!(!directory.exists());
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn qa_16_a_dropped_server_stops_and_deletes_its_directory() {
    let binaries = binaries();
    let root = root("drop");
    let server = Server::start(&binaries, &root).unwrap();
    let directory = server.directory().to_owned();
    drop(server);
    assert!(!directory.exists());
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn qa_16_each_test_database_is_a_separate_copy_of_the_template() {
    let binaries = binaries();
    let root = root("template");
    let migrations = root.join("migrations").join("kernel");
    std::fs::create_dir_all(&migrations).unwrap();
    std::fs::write(
        migrations.join("0001_init.sql"),
        "CREATE TABLE pqauth_probe (id integer NOT NULL);\n",
    )
    .unwrap();
    std::fs::write(
        migrations.join("0002_row.sql"),
        "INSERT INTO pqauth_probe (id) VALUES (1);\n",
    )
    .unwrap();
    let server = Server::start(&binaries, &root).unwrap();
    server.prepare_template(&[migrations]).unwrap();
    let first = server.create_test_database("qa_16_first").unwrap();
    let second = server.create_test_database("qa_16_second").unwrap();
    query(
        &binaries,
        &first,
        "INSERT INTO pqauth_probe (id) VALUES (2)",
    );
    assert_eq!(
        query(&binaries, &first, "SELECT count(*) FROM pqauth_probe"),
        "2"
    );
    assert_eq!(
        query(&binaries, &second, "SELECT count(*) FROM pqauth_probe"),
        "1"
    );
    server.stop().unwrap();
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn qa_16_a_bad_migration_stops_the_preparation() {
    let binaries = binaries();
    let root = root("bad-migration");
    let migrations = root.join("migrations");
    std::fs::create_dir_all(&migrations).unwrap();
    std::fs::write(migrations.join("0001_bad.sql"), "CREATE TABLE;\n").unwrap();
    let server = Server::start(&binaries, &root).unwrap();
    let error = server.prepare_template(&[migrations]).unwrap_err();
    assert!(error.to_string().contains("0001_bad.sql"), "{error}");
    server.stop().unwrap();
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn qa_16_a_test_database_name_must_be_valid() {
    let binaries = binaries();
    let root = root("bad-name");
    let server = Server::start(&binaries, &root).unwrap();
    server.prepare_template(&[]).unwrap();
    let error = server.create_test_database("Bad-Name").unwrap_err();
    assert!(matches!(error, postgres::Error::BadName(_)));
    server.stop().unwrap();
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn qa_16_two_servers_at_the_same_time_do_not_conflict() {
    let binaries = binaries();
    let root = root("two-servers");
    let first = Server::start(&binaries, &root).unwrap();
    let second = Server::start(&binaries, &root).unwrap();
    assert_ne!(first.directory(), second.directory());
    for server in [&first, &second] {
        server.prepare_template(&[]).unwrap();
        server.create_test_database("qa_16_same_name").unwrap();
    }
    first.stop().unwrap();
    second.stop().unwrap();
    assert_eq!(run_directories(&root), Vec::<PathBuf>::new());
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn qa_16_a_run_with_a_dead_owner_is_stopped_and_deleted() {
    let binaries = binaries();
    let root = root("stale");
    let server = Server::start(&binaries, &root).unwrap();
    let directory = server.directory().to_owned();
    let url = server.url("postgres");
    // A run that was killed does not stop its server. `forget` does the same.
    std::mem::forget(server);
    let mut child = Command::new("true").spawn().unwrap();
    let dead = child.id();
    child.wait().unwrap();
    std::fs::write(directory.join(postgres::OWNER_FILE), format!("{dead}\n")).unwrap();
    let live = Server::start(&binaries, &root).unwrap();

    let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&root).unwrap());
    let removed = postgres::clean_stale_runs(&binaries, &root, uid);

    assert_eq!(removed, std::slice::from_ref(&directory));
    assert!(!directory.exists());
    assert!(live.directory().exists());
    let status = Command::new(binaries.program("psql"))
        .args(["-X", "-d", &url, "-c", "SELECT 1"])
        .output()
        .unwrap()
        .status;
    assert!(!status.success());
    live.stop().unwrap();
    std::fs::remove_dir_all(&root).unwrap();
}
