//! The Postgres server of the tests (QA-16).

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fmt::Write as _;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The port number of the server. The server opens no TCP port, but the name of its
/// Unix socket contains this number.
pub const PORT: u16 = 5432;

/// The variable that gives the directory of the Postgres binaries (QA-16).
pub const BIN_VARIABLE: &str = "PQAUTH_PG_BIN";

/// The variable that gives the server to the tests (QA-16).
pub const URL_VARIABLE: &str = "PQAUTH_TEST_POSTGRES_URL";

/// The database that gets the migrations. Each test database is a copy of it (QA-16).
pub const TEMPLATE_DATABASE: &str = "pqauth_template";

/// The start of the name of each run directory.
pub const RUN_PREFIX: &str = "pqauth-pg-";

/// The file in a run directory that holds the process identifier of its owner.
pub const OWNER_FILE: &str = "owner.pid";

/// An error of the Postgres xtask.
#[derive(Debug)]
pub enum Error {
    /// The xtask cannot find the Postgres binaries.
    NoBinary {
        /// The value of `PQAUTH_PG_BIN`, if it is set.
        bin: Option<PathBuf>,
    },
    /// An operation on a file or a process failed.
    Io {
        /// The step that failed.
        step: String,
        /// The error of the operation.
        source: io::Error,
    },
    /// A Postgres program stopped with a failure.
    Failed {
        /// The step that failed.
        step: String,
        /// The output of the program.
        output: String,
    },
    /// A database name is not valid.
    BadName(String),
    /// A path has a character that is not in the safe set of [`path_is_safe`].
    UnsafePath(PathBuf),
}

impl fmt::Display for Error {
    // The debug form shows each special character of an unsafe path.
    #[allow(clippy::unnecessary_debug_formatting)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoBinary { bin: Some(bin) } => write!(
                f,
                "{BIN_VARIABLE} is {}, but that directory has no initdb",
                bin.display()
            ),
            Self::NoBinary { bin: None } => write!(
                f,
                "cannot find initdb on PATH. Run the command in the Nix flake shell \
                 (scripts/dev.sh cargo xtask test), or set {BIN_VARIABLE} \
                 to the directory of the Postgres binaries"
            ),
            Self::Io { step, source } => write!(f, "{step}: {source}"),
            Self::Failed { step, output } => write!(f, "{step} failed:\n{output}"),
            Self::BadName(name) => write!(f, "{name:?} is not a valid database name"),
            Self::UnsafePath(path) => write!(
                f,
                "the path {path:?} has a character that is not a letter, a digit, \
                 '/', '.', '-', '_' or '~'. Set TMPDIR to a different directory"
            ),
        }
    }
}

impl std::error::Error for Error {}

/// The directory of the Postgres binaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binaries {
    dir: PathBuf,
}

impl Binaries {
    /// Gives the path of one Postgres program, for example `pg_ctl`.
    #[must_use]
    pub fn program(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }
}

/// Finds the Postgres binaries: first in `pg_bin` (the value of `PQAUTH_PG_BIN`),
/// then in the directories of `path` (the value of `PATH`). The xtask does not
/// download a binary (QA-16).
///
/// # Errors
///
/// [`Error::NoBinary`] if no directory has `initdb`.
pub fn find_binaries(pg_bin: Option<&OsStr>, path: Option<&OsStr>) -> Result<Binaries, Error> {
    if let Some(dir) = pg_bin {
        let dir = PathBuf::from(dir);
        if dir.join("initdb").is_file() {
            return Ok(Binaries { dir });
        }
        return Err(Error::NoBinary { bin: Some(dir) });
    }
    path.into_iter()
        .flat_map(std::env::split_paths)
        .find(|dir| dir.join("initdb").is_file())
        .map(|dir| Binaries { dir })
        .ok_or(Error::NoBinary { bin: None })
}

/// Gives the URL of one database on the server with its socket in `socket_directory`.
/// The URL names no TCP host.
#[must_use]
pub fn connection_url(socket_directory: &Path, database: &str) -> String {
    let mut host = String::new();
    for byte in socket_directory.as_os_str().as_encoded_bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(byte) {
            host.push(char::from(*byte));
        } else {
            let _ = write!(host, "%{byte:02X}");
        }
    }
    format!("postgresql:///{database}?host={host}&port={PORT}")
}

/// Tells if a name is a valid name for a test database: a lower-case letter or an
/// underscore, then lower-case letters, digits and underscores, with a maximum of 63
/// characters. Thus Postgres accepts the name with no quotes.
#[must_use]
pub fn database_name_is_valid(name: &str) -> bool {
    let mut bytes = name.bytes();
    let first_is_valid = bytes
        .next()
        .is_some_and(|b| b.is_ascii_lowercase() || b == b'_');
    first_is_valid
        && name.len() <= 63
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Gives the arguments of `cargo` for `cargo xtask test`. The xtask forwards its own
/// arguments. With no argument, it tests the workspace.
#[must_use]
pub fn cargo_test_args(forwarded: &[OsString]) -> Vec<OsString> {
    let mut args = vec![OsString::from("test")];
    if forwarded.is_empty() {
        args.push(OsString::from("--workspace"));
    } else {
        args.extend(forwarded.iter().cloned());
    }
    args
}

/// Creates a new run directory in `root` that only the current user can open (QA-16).
/// The name contains the process identifier of the owner and a counter. Thus two runs
/// at the same time get two different directories. The directory holds the identifier
/// of its owner in [`OWNER_FILE`].
///
/// # Errors
///
/// An error of the file system.
pub fn create_run_directory(root: &Path, owner: u32) -> io::Result<PathBuf> {
    let mut builder = std::fs::DirBuilder::new();
    builder.mode(0o700);
    for counter in 0_u32.. {
        let dir = root.join(format!("{RUN_PREFIX}{owner}-{counter}"));
        match builder.create(&dir) {
            Ok(()) => {
                std::fs::write(dir.join(OWNER_FILE), format!("{owner}\n"))?;
                return Ok(dir);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::other("no free name for a run directory"))
}

/// Tells if a run directory is stale: its owner file names a process that is not alive.
/// Without a valid owner file, the run is possibly at its start, thus it is not stale.
pub fn run_is_stale(owner_file: Option<&str>, is_alive: impl Fn(u32) -> bool) -> bool {
    owner_file
        .and_then(|text| text.trim().parse::<u32>().ok())
        .is_some_and(|pid| !is_alive(pid))
}

/// Tells if a process is alive. It sends the signal 0 with the `kill` command of `sh`.
#[must_use]
pub fn process_is_alive(pid: u32) -> bool {
    Command::new("sh")
        .args(["-c", "kill -0 \"$1\" 2>/dev/null", "sh", &pid.to_string()])
        .status()
        .is_ok_and(|status| status.success())
}

/// Gives the migration directories of the Postgres store, in the sequence of
/// application. Each directory holds the `.sql` files of one namespace (STO-7, STO-17).
///
/// Slice 1.1 adds the directory of each feature here.
#[must_use]
pub fn migration_directories(workspace: &Path) -> Vec<PathBuf> {
    vec![
        workspace.join("crates/storage/postgres/migrations/kernel"),
        workspace.join("crates/storage/postgres/migrations/credentials"),
        workspace.join("crates/storage/postgres/migrations/passwordless"),
        workspace.join("crates/storage/postgres/migrations/two_factor"),
        workspace.join("crates/storage/postgres/migrations/oauth_client"),
        workspace.join("crates/storage/postgres/migrations/tokens"),
        workspace.join("crates/storage/postgres/migrations/api_keys"),
        workspace.join("crates/storage/postgres/migrations/organizations"),
        workspace.join("crates/storage/postgres/migrations/admin"),
        workspace.join("crates/storage/postgres/migrations/oauth_provider"),
        workspace.join("crates/storage/postgres/migrations/passkeys"),
    ]
}

/// Gives the directories of the store crates that use the checked macros of sqlx.
/// `cargo xtask db prepare` writes the `.sqlx` data of each crate (STO-18).
#[must_use]
pub fn prepare_crates(workspace: &Path) -> Vec<PathBuf> {
    vec![workspace.join("crates/storage/postgres")]
}

/// Gives the arguments of `cargo` that write the `.sqlx` data of a store crate (STO-18).
/// The store crate compiles with each cargo feature on. Thus the data has the statements
/// of each feature (STO-2).
#[must_use]
pub fn prepare_args() -> Vec<&'static str> {
    vec!["sqlx", "prepare", "--", "--all-features"]
}

/// Gives the arguments of `initdb` for a new data directory (QA-16).
#[must_use]
pub fn initdb_args(data: &Path) -> Vec<OsString> {
    let mut args = vec![OsString::from("-D"), data.as_os_str().to_owned()];
    args.extend(
        [
            "--no-sync",
            "--auth=trust",
            "--encoding=UTF8",
            "--no-locale",
        ]
        .iter()
        .map(OsString::from),
    );
    args
}

/// Tells if a path has only ASCII letters, digits, and the characters `/ . - _ ~`.
/// The settings of Postgres can contain such a path with no escape. A quote, a
/// backslash, a comma or a double quote has a special meaning in a setting, thus the
/// xtask does not use a path with such a character.
#[must_use]
pub fn path_is_safe(path: &Path) -> bool {
    path.as_os_str()
        .as_encoded_bytes()
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || b"/.-_~".contains(byte))
}

/// Gives the lines that the xtask adds to `postgresql.conf` (QA-16).
/// The server opens no TCP port, and its Unix socket is in `socket_directory`.
/// The data of a test run has no value after the run, thus the server does not sync.
///
/// # Errors
///
/// [`Error::UnsafePath`] if `socket_directory` is not safe (see [`path_is_safe`]).
pub fn server_settings(socket_directory: &Path) -> Result<String, Error> {
    if !path_is_safe(socket_directory) {
        return Err(Error::UnsafePath(socket_directory.to_owned()));
    }
    let socket_directory = socket_directory.to_string_lossy();
    Ok(format!(
        "listen_addresses = ''\n\
         unix_socket_directories = '{socket_directory}'\n\
         port = {PORT}\n\
         fsync = off\n\
         synchronous_commit = off\n\
         full_page_writes = off\n"
    ))
}

/// Runs a program and gives an error with its output if it fails.
fn run(step: &str, command: &mut Command) -> Result<(), Error> {
    let output = command.output().map_err(|source| Error::Io {
        step: step.to_owned(),
        source,
    })?;
    if output.status.success() {
        return Ok(());
    }
    Err(Error::Failed {
        step: step.to_owned(),
        output: format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
    })
}

/// One Postgres server in its own run directory (QA-16).
///
/// The run directory holds the data directory, the Unix socket and the log of the
/// server. When the value stops or is dropped, the server stops and the directory is
/// deleted.
#[derive(Debug)]
pub struct Server {
    binaries: Binaries,
    directory: PathBuf,
    stopped: bool,
}

impl Server {
    /// Creates a run directory in `root`, runs `initdb` and starts the server.
    ///
    /// # Errors
    ///
    /// An error of the file system, or of `initdb` or `pg_ctl`.
    pub fn start(binaries: &Binaries, root: &Path) -> Result<Self, Error> {
        if !path_is_safe(root) {
            return Err(Error::UnsafePath(root.to_owned()));
        }
        let directory =
            create_run_directory(root, std::process::id()).map_err(|source| Error::Io {
                step: format!("create a run directory in {}", root.display()),
                source,
            })?;
        let server = Self {
            binaries: binaries.clone(),
            directory,
            stopped: false,
        };
        let data = server.data_directory();
        run(
            "initdb",
            Command::new(binaries.program("initdb")).args(initdb_args(&data)),
        )?;
        let settings = server_settings(&server.directory)?;
        std::fs::OpenOptions::new()
            .append(true)
            .open(data.join("postgresql.conf"))
            .and_then(|mut file| io::Write::write_all(&mut file, settings.as_bytes()))
            .map_err(|source| Error::Io {
                step: "write postgresql.conf".to_owned(),
                source,
            })?;
        let log = server.directory.join("server.log");
        let started = run(
            "pg_ctl start",
            Command::new(binaries.program("pg_ctl"))
                .args(["start", "-w", "-s", "-D"])
                .arg(&data)
                .arg("-l")
                .arg(&log),
        );
        if let Err(Error::Failed { step, output }) = started {
            let log = std::fs::read_to_string(&log).unwrap_or_default();
            return Err(Error::Failed {
                step,
                output: format!("{output}{log}"),
            });
        }
        started.map(|()| server)
    }

    /// Gives the run directory. The Unix socket of the server is in it.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    fn data_directory(&self) -> PathBuf {
        self.directory.join("data")
    }

    /// Gives the URL of one database on this server.
    #[must_use]
    pub fn url(&self, database: &str) -> String {
        connection_url(&self.directory, database)
    }

    fn createdb(&self, name: &str, template: Option<&str>) -> Result<(), Error> {
        let mut command = Command::new(self.binaries.program("createdb"));
        command
            .arg("-h")
            .arg(&self.directory)
            .args(["-p", &PORT.to_string()]);
        if let Some(template) = template {
            command.args(["-T", template]);
        }
        run(&format!("createdb {name}"), command.arg(name))
    }

    /// Applies the `.sql` files of each directory to `database`. The files of one
    /// directory go in the sequence of their names, and each file is one transaction.
    ///
    /// # Errors
    ///
    /// An error of the file system, or a file that `psql` cannot apply.
    pub fn apply_migrations(&self, database: &str, directories: &[PathBuf]) -> Result<(), Error> {
        let url = self.url(database);
        for directory in directories {
            let mut files: Vec<PathBuf> = std::fs::read_dir(directory)
                .and_then(|entries| {
                    entries
                        .map(|entry| entry.map(|entry| entry.path()))
                        .collect()
                })
                .map_err(|source| Error::Io {
                    step: format!("read {}", directory.display()),
                    source,
                })?;
            files.retain(|file| file.extension().is_some_and(|ext| ext == "sql"));
            files.sort();
            for file in files {
                run(
                    &format!("apply {}", file.display()),
                    Command::new(self.binaries.program("psql"))
                        .args(["-X", "-q", "-1", "-v", "ON_ERROR_STOP=1", "-d", &url, "-f"])
                        .arg(&file),
                )?;
            }
        }
        Ok(())
    }

    /// Creates the template database and applies the migrations to it (QA-16).
    /// After this call, no connection to the template stays open.
    ///
    /// # Errors
    ///
    /// An error of `createdb` or of a migration.
    pub fn prepare_template(&self, migrations: &[PathBuf]) -> Result<(), Error> {
        self.createdb(TEMPLATE_DATABASE, None)?;
        self.apply_migrations(TEMPLATE_DATABASE, migrations)
    }

    /// Creates a test database as a copy of the template, and gives its URL (QA-16).
    ///
    /// # Errors
    ///
    /// [`Error::BadName`] if the name is not valid, or an error of `createdb`.
    pub fn create_test_database(&self, name: &str) -> Result<String, Error> {
        if !database_name_is_valid(name) {
            return Err(Error::BadName(name.to_owned()));
        }
        self.createdb(name, Some(TEMPLATE_DATABASE))?;
        Ok(self.url(name))
    }

    /// Stops the server and deletes the run directory.
    ///
    /// # Errors
    ///
    /// An error of `pg_ctl` or of the file system.
    pub fn stop(mut self) -> Result<(), Error> {
        self.stopped = true;
        stop_server(&self.binaries, &self.directory, "fast")?;
        delete_run(&self.directory)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if !self.stopped && stop_server(&self.binaries, &self.directory, "fast").is_ok() {
            let _ = delete_run(&self.directory);
        }
    }
}

/// Stops the server of a run directory with `pg_ctl stop` and the given mode.
/// If `pg_ctl status` says that no server runs (exit code 3 or 4), the stop is a
/// success. Only after a success can the xtask delete the directory: without its data
/// directory, a server that runs cannot be found again.
fn stop_server(binaries: &Binaries, directory: &Path, mode: &str) -> Result<(), Error> {
    let data = directory.join("data");
    let status = Command::new(binaries.program("pg_ctl"))
        .args(["status", "-D"])
        .arg(&data)
        .output();
    if let Ok(status) = status
        && matches!(status.status.code(), Some(3 | 4))
    {
        return Ok(());
    }
    run(
        "pg_ctl stop",
        Command::new(binaries.program("pg_ctl"))
            .args(["stop", "-w", "-s", "-m", mode, "-D"])
            .arg(&data),
    )
}

/// Deletes a run directory after its server stopped.
fn delete_run(directory: &Path) -> Result<(), Error> {
    std::fs::remove_dir_all(directory).map_err(|source| Error::Io {
        step: format!("delete {}", directory.display()),
        source,
    })
}

/// Tells if the cleanup can trust a run directory. These conditions must all be true:
///
/// - The run directory is a real directory, not a link.
/// - The user `uid` owns it, and its mode is 0700.
/// - `data` is a real directory or does not exist, and is not a link.
/// - [`OWNER_FILE`] is a real file, not a link.
///
/// A different user can make a directory with the same prefix in a shared temporary
/// directory. Thus the cleanup does not stop or delete a directory that fails this check.
#[must_use]
pub fn run_directory_is_safe(directory: &Path, uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    let directory_is_safe = std::fs::symlink_metadata(directory).is_ok_and(|metadata| {
        metadata.file_type().is_dir() && metadata.uid() == uid && metadata.mode() & 0o777 == 0o700
    });
    let data_is_safe = match std::fs::symlink_metadata(directory.join("data")) {
        Ok(metadata) => metadata.file_type().is_dir(),
        Err(error) => error.kind() == io::ErrorKind::NotFound,
    };
    let owner_is_safe = std::fs::symlink_metadata(directory.join(OWNER_FILE))
        .is_ok_and(|metadata| metadata.file_type().is_file());
    directory_is_safe && data_is_safe && owner_is_safe
}

/// Stops the server of each stale run directory in `root`, and deletes the directory.
/// A run that was killed leaves such a directory. The cleanup examines only a directory
/// that [`run_directory_is_safe`] accepts for the user `uid`. Gives the deleted
/// directories.
///
/// The standard library cannot give the user identifier of the process. Thus the caller
/// gives the owner of a directory that the process created.
pub fn clean_stale_runs(binaries: &Binaries, root: &Path, uid: u32) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut removed = Vec::new();
    for entry in entries.flatten() {
        let directory = entry.path();
        let is_run = entry.file_name().to_string_lossy().starts_with(RUN_PREFIX);
        if is_run
            && run_directory_is_safe(&directory, uid)
            && run_is_stale(
                std::fs::read_to_string(directory.join(OWNER_FILE))
                    .ok()
                    .as_deref(),
                process_is_alive,
            )
            && stop_server(binaries, &directory, "immediate").is_ok()
            && delete_run(&directory).is_ok()
        {
            removed.push(directory);
        }
    }
    removed
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    #[test]
    fn qa_16_initdb_gets_no_sync_trust_utf8_and_no_locale() {
        let args = initdb_args(Path::new("/run/data"));
        let expected: Vec<OsString> = [
            "-D",
            "/run/data",
            "--no-sync",
            "--auth=trust",
            "--encoding=UTF8",
            "--no-locale",
        ]
        .iter()
        .map(OsString::from)
        .collect();
        assert_eq!(args, expected);
    }

    #[test]
    fn qa_16_the_server_has_no_tcp_port_and_no_durability() {
        let settings = server_settings(Path::new("/run")).unwrap();
        for line in [
            "listen_addresses = ''",
            "unix_socket_directories = '/run'",
            "port = 5432",
            "fsync = off",
            "synchronous_commit = off",
            "full_page_writes = off",
        ] {
            assert!(settings.lines().any(|l| l == line), "no line {line}");
        }
    }

    #[test]
    fn qa_16_a_socket_path_with_a_special_character_is_refused() {
        for path in [
            "/r'un", "/r\\un", "/r,un", "/r\"un", "/r un", "/r\nun", "/r#un",
        ] {
            let error = server_settings(Path::new(path)).unwrap_err();
            assert!(
                matches!(&error, Error::UnsafePath(refused) if refused == Path::new(path)),
                "{path:?} was not refused"
            );
            assert!(error.to_string().contains("TMPDIR"), "{error}");
        }
    }

    #[test]
    fn qa_16_a_usual_temporary_path_is_accepted() {
        for path in [
            "/tmp/nix-shell.CgOI6K/pqauth-pg-12-0",
            "/var/folders/x_/a1/T/pqauth-pg-1-2",
            "/home/a.b/c~d/e-f_g",
        ] {
            let settings = server_settings(Path::new(path)).unwrap();
            assert!(settings.contains(&format!("unix_socket_directories = '{path}'")));
        }
    }

    #[test]
    fn qa_16_a_server_in_an_unsafe_directory_does_not_start() {
        let root = scratch("unsafe").join("a,b");
        std::fs::create_dir(&root).unwrap();
        let binaries = Binaries {
            dir: PathBuf::from("/nonexistent"),
        };
        let error = Server::start(&binaries, &root).unwrap_err();
        assert!(matches!(error, Error::UnsafePath(_)), "{error}");
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        std::fs::remove_dir_all(root.parent().unwrap()).unwrap();
    }

    #[test]
    fn qa_16_the_url_names_the_socket_directory_and_no_tcp_host() {
        let url = connection_url(Path::new("/tmp/pqauth-pg-1-0"), "postgres");
        assert_eq!(
            url,
            "postgresql:///postgres?host=%2Ftmp%2Fpqauth-pg-1-0&port=5432"
        );
    }

    #[test]
    fn qa_16_the_url_encodes_a_space_and_a_percent_sign() {
        let url = connection_url(Path::new("/a b%"), "db");
        assert_eq!(url, "postgresql:///db?host=%2Fa%20b%25&port=5432");
    }

    /// Makes a new empty directory for one unit test, with mode 0700. The test deletes it.
    fn scratch(name: &str) -> PathBuf {
        use std::os::unix::fs::DirBuilderExt;
        static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let counter = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "xtask-unit-{name}-{}-{counter}",
            std::process::id()
        ));
        // `create` fails if the directory exists. Thus the test never uses a directory
        // that a different user made first.
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .unwrap_or_else(|error| panic!("cannot create {}: {error}", dir.display()));
        dir
    }

    #[test]
    fn qa_16_pqauth_pg_bin_comes_before_path() {
        let dir = scratch("bin-first");
        let (first, second) = (dir.join("first"), dir.join("second"));
        for bin in [&first, &second] {
            std::fs::create_dir(bin).unwrap();
            std::fs::write(bin.join("initdb"), "").unwrap();
        }
        let path = std::env::join_paths([&second]).unwrap();
        let binaries = find_binaries(Some(first.as_os_str()), Some(&path)).unwrap();
        assert_eq!(binaries.program("pg_ctl"), first.join("pg_ctl"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn qa_16_the_binaries_come_from_path_when_pqauth_pg_bin_is_not_set() {
        let dir = scratch("bin-path");
        let (empty, bin) = (dir.join("empty"), dir.join("bin"));
        std::fs::create_dir(&empty).unwrap();
        std::fs::create_dir(&bin).unwrap();
        std::fs::write(bin.join("initdb"), "").unwrap();
        let path = std::env::join_paths([&empty, &bin]).unwrap();
        let binaries = find_binaries(None, Some(&path)).unwrap();
        assert_eq!(binaries.program("psql"), bin.join("psql"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn qa_16_without_a_binary_the_error_names_the_nix_flake() {
        let dir = scratch("bin-none");
        let path = std::env::join_paths([&dir]).unwrap();
        let error = find_binaries(None, Some(&path)).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("scripts/dev.sh cargo xtask test")
        );
        let error = find_binaries(Some(dir.as_os_str()), None).unwrap_err();
        assert!(error.to_string().contains("PQAUTH_PG_BIN"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn qa_16_a_database_name_has_only_lower_case_letters_digits_and_underscores() {
        assert!(database_name_is_valid("pqauth_template"));
        assert!(database_name_is_valid("qa_3_test_1"));
        assert!(database_name_is_valid(&"a".repeat(63)));
        assert!(!database_name_is_valid(&"a".repeat(64)));
        assert!(!database_name_is_valid(""));
        assert!(!database_name_is_valid("1abc"));
        assert!(!database_name_is_valid("Abc"));
        assert!(!database_name_is_valid("a-b"));
        assert!(!database_name_is_valid("a\"b"));
    }

    #[test]
    fn qa_16_cargo_test_runs_the_workspace_when_no_argument_is_given() {
        assert_eq!(cargo_test_args(&[]), ["test", "--workspace"]);
        let forwarded = [OsString::from("-p"), OsString::from("xtask")];
        assert_eq!(cargo_test_args(&forwarded), ["test", "-p", "xtask"]);
    }

    #[test]
    fn qa_16_two_run_directories_have_different_names_and_only_the_owner_can_open_them() {
        use std::os::unix::fs::PermissionsExt;
        let root = scratch("run-dirs");
        let first = create_run_directory(&root, 7).unwrap();
        let second = create_run_directory(&root, 7).unwrap();
        assert_ne!(first, second);
        for dir in [&first, &second] {
            let mode = std::fs::metadata(dir).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
            let owner = std::fs::read_to_string(dir.join(OWNER_FILE)).unwrap();
            assert_eq!(owner.trim(), "7");
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn qa_16_a_run_with_a_dead_owner_is_stale() {
        assert!(run_is_stale(Some("41\n"), |_| false));
    }

    #[test]
    fn qa_16_a_run_with_a_live_owner_is_not_stale() {
        assert!(!run_is_stale(Some("41\n"), |pid| pid == 41));
    }

    #[test]
    fn qa_16_a_run_with_no_owner_file_or_a_bad_owner_file_is_not_stale() {
        assert!(!run_is_stale(None, |_| false));
        assert!(!run_is_stale(Some("not a pid"), |_| false));
    }

    #[test]
    fn qa_16_this_process_is_alive() {
        assert!(process_is_alive(std::process::id()));
    }

    #[test]
    fn sto_17_the_migrations_are_the_kernel_directory_of_the_postgres_store() {
        assert_eq!(
            migration_directories(Path::new("/w")),
            vec![
                PathBuf::from("/w/crates/storage/postgres/migrations/kernel"),
                PathBuf::from("/w/crates/storage/postgres/migrations/credentials"),
                PathBuf::from("/w/crates/storage/postgres/migrations/passwordless"),
                PathBuf::from("/w/crates/storage/postgres/migrations/two_factor"),
                PathBuf::from("/w/crates/storage/postgres/migrations/oauth_client"),
                PathBuf::from("/w/crates/storage/postgres/migrations/tokens"),
                PathBuf::from("/w/crates/storage/postgres/migrations/api_keys"),
                PathBuf::from("/w/crates/storage/postgres/migrations/organizations"),
                PathBuf::from("/w/crates/storage/postgres/migrations/admin"),
                PathBuf::from("/w/crates/storage/postgres/migrations/oauth_provider"),
                PathBuf::from("/w/crates/storage/postgres/migrations/passkeys"),
            ]
        );
    }

    #[test]
    fn sto_2_db_prepare_compiles_each_cargo_feature_of_the_store() {
        assert_eq!(prepare_args(), ["sqlx", "prepare", "--", "--all-features"]);
    }

    #[test]
    fn sto_18_db_prepare_writes_the_data_of_the_postgres_store() {
        assert_eq!(
            prepare_crates(Path::new("/w")),
            vec![PathBuf::from("/w/crates/storage/postgres")]
        );
    }

    /// Writes a program as a `sh` script, with mode 0700, in a new file.
    ///
    /// A `sh` child writes the file. If the test process opened it for writing, a
    /// parallel test that forks at that time gives its child a copy of the descriptor.
    /// Then the execution of the script fails with "Text file busy" (ETXTBSY).
    fn script(path: &Path, body: &str) {
        let status = Command::new("sh")
            .args([
                "-c",
                r#"set -C && umask 077 && printf '%s\n' "$2" > "$1" && chmod 700 "$1""#,
            ])
            .arg("sh")
            .arg(path)
            .arg(format!("#!/bin/sh\n{body}"))
            .status()
            .unwrap();
        assert!(status.success(), "cannot write {}", path.display());
    }

    /// Makes fake Postgres binaries in `dir`. The fake `initdb` makes the data
    /// directory. The fake `pg_ctl` starts with success, and runs `pg_ctl_other` for
    /// each other command.
    fn fake_binaries(dir: &Path, pg_ctl_other: &str) -> Binaries {
        script(
            &dir.join("initdb"),
            "mkdir \"$2\" && : > \"$2/postgresql.conf\"",
        );
        script(
            &dir.join("pg_ctl"),
            &format!("case \"$1\" in start) exit 0;; *) {pg_ctl_other};; esac"),
        );
        Binaries {
            dir: dir.to_owned(),
        }
    }

    /// Gives the identifier of a process that stopped.
    fn dead_pid() -> u32 {
        let mut child = Command::new("true").spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        pid
    }

    /// Makes a stale run directory with a data directory, as a killed run leaves it.
    fn stale_run(root: &Path) -> PathBuf {
        let directory = create_run_directory(root, dead_pid()).unwrap();
        std::fs::create_dir(directory.join("data")).unwrap();
        directory
    }

    #[test]
    fn qa_16_a_failed_stop_keeps_the_run_directory_and_gives_the_error() {
        let dir = scratch("stop-fails");
        let binaries = fake_binaries(&dir, "exit 1");
        let server = Server::start(&binaries, &dir).unwrap();
        let directory = server.directory().to_owned();
        let error = server.stop().unwrap_err();
        assert!(error.to_string().contains("pg_ctl stop"), "{error}");
        assert!(directory.join(OWNER_FILE).exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn qa_16_a_dropped_server_that_does_not_stop_keeps_its_directory() {
        let dir = scratch("drop-fails");
        let binaries = fake_binaries(&dir, "exit 1");
        let server = Server::start(&binaries, &dir).unwrap();
        let directory = server.directory().to_owned();
        drop(server);
        assert!(directory.join(OWNER_FILE).exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn qa_16_the_cleanup_keeps_a_stale_run_that_does_not_stop() {
        let dir = scratch("clean-fails");
        let binaries = fake_binaries(&dir, "exit 1");
        let directory = stale_run(&dir);
        assert_eq!(
            clean_stale_runs(&binaries, &dir, uid(&dir)),
            Vec::<PathBuf>::new()
        );
        assert!(directory.join(OWNER_FILE).exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn qa_16_the_cleanup_deletes_a_stale_run_with_no_server() {
        let dir = scratch("clean-no-server");
        // `pg_ctl status` gives 3 when no server runs, and `pg_ctl stop` then fails.
        let binaries = fake_binaries(&dir, "[ \"$1\" = status ] && exit 3; exit 1");
        let directory = stale_run(&dir);
        assert_eq!(
            clean_stale_runs(&binaries, &dir, uid(&dir)),
            std::slice::from_ref(&directory)
        );
        assert!(!directory.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Gives the user identifier of the owner of a path.
    fn uid(path: &Path) -> u32 {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(path).unwrap().uid()
    }

    /// Makes a root with fake binaries in `bin/`. The fake `pg_ctl` writes each call to
    /// the file `calls` and succeeds. Gives the root, the binaries and the `calls` path.
    fn recording_root(name: &str) -> (PathBuf, Binaries, PathBuf) {
        let root = scratch(name);
        let bin = root.join("bin");
        std::fs::create_dir(&bin).unwrap();
        let calls = bin.join("calls");
        let binaries = fake_binaries(&bin, &format!("echo \"$@\" >> '{}'", calls.display()));
        (root, binaries, calls)
    }

    /// Runs the cleanup and makes sure that it deleted nothing and stopped nothing.
    fn assert_refused(root: &Path, binaries: &Binaries, calls: &Path, candidate: &Path) {
        assert_eq!(
            clean_stale_runs(binaries, root, uid(root)),
            Vec::<PathBuf>::new()
        );
        assert!(std::fs::symlink_metadata(candidate).is_ok());
        assert!(!calls.exists(), "pg_ctl ran");
    }

    #[test]
    fn qa_16_a_stale_run_that_the_user_owns_is_safe() {
        let root = scratch("safe");
        let directory = stale_run(&root);
        assert!(run_directory_is_safe(&directory, uid(&root)));
        assert!(!run_directory_is_safe(&directory, uid(&root) + 1));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn qa_16_the_cleanup_refuses_a_link_as_the_run_directory() {
        let (root, binaries, calls) = recording_root("link-run");
        let target = stale_run(&root.join("bin"));
        let link = root.join(format!("{RUN_PREFIX}1-0"));
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(!run_directory_is_safe(&link, uid(&root)));
        assert_refused(&root, &binaries, &calls, &link);
        assert!(target.join("data").exists());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn qa_16_the_cleanup_refuses_a_link_as_the_data_directory() {
        let (root, binaries, calls) = recording_root("link-data");
        let other_cluster = root.join("bin").join("cluster");
        std::fs::create_dir(&other_cluster).unwrap();
        let directory = create_run_directory(&root, dead_pid()).unwrap();
        std::os::unix::fs::symlink(&other_cluster, directory.join("data")).unwrap();
        assert!(!run_directory_is_safe(&directory, uid(&root)));
        assert_refused(&root, &binaries, &calls, &directory);
        assert!(other_cluster.exists());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn qa_16_the_cleanup_refuses_a_link_as_the_owner_file() {
        let (root, binaries, calls) = recording_root("link-owner");
        let directory = stale_run(&root);
        let owner = directory.join(OWNER_FILE);
        let text = std::fs::read_to_string(&owner).unwrap();
        std::fs::remove_file(&owner).unwrap();
        let real = root.join("bin").join("owner");
        std::fs::write(&real, text).unwrap();
        std::os::unix::fs::symlink(&real, &owner).unwrap();
        assert!(!run_directory_is_safe(&directory, uid(&root)));
        assert_refused(&root, &binaries, &calls, &directory);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn qa_16_the_cleanup_refuses_a_run_directory_with_a_mode_that_is_not_0700() {
        use std::os::unix::fs::PermissionsExt;
        let (root, binaries, calls) = recording_root("mode");
        let directory = stale_run(&root);
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!run_directory_is_safe(&directory, uid(&root)));
        assert_refused(&root, &binaries, &calls, &directory);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn qa_16_the_cleanup_refuses_a_run_directory_of_a_different_user() {
        let (root, binaries, calls) = recording_root("other-user");
        let directory = stale_run(&root);
        assert_eq!(
            clean_stale_runs(&binaries, &root, uid(&root) + 1),
            Vec::<PathBuf>::new()
        );
        assert!(directory.exists());
        assert!(!calls.exists(), "pg_ctl ran");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn qa_16_the_cleanup_stops_and_deletes_a_safe_stale_run() {
        let (root, binaries, calls) = recording_root("safe-clean");
        let directory = stale_run(&root);
        assert_eq!(
            clean_stale_runs(&binaries, &root, uid(&root)),
            std::slice::from_ref(&directory)
        );
        assert!(!directory.exists());
        assert!(std::fs::read_to_string(&calls).unwrap().contains("stop"));
        std::fs::remove_dir_all(&root).unwrap();
    }
}
