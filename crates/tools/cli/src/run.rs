//! The commands that run (PLT-3).

use core::fmt;
use std::io::{self, Write};

use pqauth_core::Auth;
use pqauth_core::ports::Entropy;
use pqauth_store_sql::{Migration, MigrationDriver, MigrationError};
use pqauth_types::Timestamp;

use crate::command::Command;

/// An auth command failed (PLT-3).
#[derive(Debug)]
#[non_exhaustive]
pub enum CliError {
    /// The command cannot write its output.
    Output(io::Error),
    /// The entropy source failed.
    Entropy,
    /// The command `migrate` has no migrations: the application gave no [`Migrations`].
    NoMigrations,
    /// No enabled feature has signing keys. Thus `keys rotate` has nothing to rotate (TOK-2).
    NoSigningKeys,
    /// The kernel failed.
    Auth(pqauth_core::AuthError),
    /// The migration runner failed (STO-7).
    Migration(MigrationError),
    /// The clock port gave a time that is not valid.
    Clock,
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Output(error) => write!(f, "the auth command cannot write its output: {error}"),
            Self::Entropy => f.write_str("the entropy source failed"),
            Self::NoMigrations => f.write_str(
                "the application gave no migrations: give the store and its migrations to run_with",
            ),
            Self::NoSigningKeys => f.write_str(
                "no enabled feature has signing keys: there is no signing key to rotate",
            ),
            Self::Auth(error) => write!(f, "the auth command failed: {error}"),
            Self::Migration(error) => fmt::Display::fmt(error, f),
            Self::Clock => f.write_str("the clock gave a time that is not valid"),
        }
    }
}

impl std::error::Error for CliError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Output(error) => Some(error),
            Self::Auth(error) => Some(error),
            Self::Migration(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for CliError {
    fn from(error: io::Error) -> Self {
        Self::Output(error)
    }
}

/// Runs `auth keys generate-root`: prints a new root key on stdout (PLT-3, CRY-3).
///
/// The key is 32 random bytes from the entropy source of the operating system, as
/// base64url text with no padding. This function does not use the `Auth` value. Thus
/// the application can run it before it has a root key.
///
/// The output is a secret. Put it into the secret store of the application. Do not
/// keep it in a log or in the history of the shell.
///
/// # Errors
///
/// Returns [`CliError::Entropy`] if the entropy source fails, and
/// [`CliError::Output`] if stdout fails.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub fn generate_root_key() -> Result<(), CliError> {
    generate_root_key_to(&pqauth_crypto::OsEntropy, &mut io::stdout())
}

/// Runs `auth keys generate-root` with the entropy source `entropy`, and writes the new
/// root key to `out` (PLT-3, CRY-3).
///
/// # Errors
///
/// Returns [`CliError::Entropy`] if `entropy` fails, and [`CliError::Output`] if `out`
/// fails.
pub fn generate_root_key_to(entropy: &dyn Entropy, out: &mut dyn Write) -> Result<(), CliError> {
    let key = pqauth_crypto::generate_root_key(entropy).map_err(|_| CliError::Entropy)?;
    writeln!(out, "{}", key.expose_secret())?;
    Ok(())
}

/// The migrations of the store of the application, for the command `migrate` (STO-7).
///
/// The kernel does not depend on a store crate (WS-2). Thus the application gives its
/// store value and the migration list of the store crate:
///
/// ```ignore
/// let migrations = pqauth_cli::Migrations::new(&store, pqauth_store_postgres::MIGRATIONS);
/// pqauth_cli::run_with(command, &auth, Some(migrations), &mut std::io::stdout()).await?;
/// ```
#[derive(Clone, Copy)]
pub struct Migrations<'a> {
    driver: &'a dyn MigrationDriver,
    list: &'a [Migration],
}

impl<'a> Migrations<'a> {
    /// Gives the migrations `list` of the store `driver`.
    #[must_use]
    pub fn new(driver: &'a dyn MigrationDriver, list: &'a [Migration]) -> Self {
        Self { driver, list }
    }
}

/// Runs `command` with `auth`, and writes the output to stdout (PLT-3).
///
/// The command `migrate` must have the migrations of the store. Use [`run_with`] for it.
///
/// # Errors
///
/// Each error of [`run_with`]. The command `migrate` gives [`CliError::NoMigrations`].
pub async fn run(command: Command, auth: &Auth) -> Result<(), CliError> {
    run_with(command, auth, None, &mut io::stdout()).await
}

/// Runs `command` with `auth` and `migrations`, and writes the output to `out` (PLT-3).
///
/// No command writes a secret, except `keys generate-root`. That command uses the
/// entropy port of `auth`.
///
/// # Errors
///
/// Returns [`CliError::Output`] if `out` fails. Each command gives its own errors.
pub async fn run_with(
    command: Command,
    auth: &Auth,
    migrations: Option<Migrations<'_>>,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    match command {
        Command::Migrate { plan } => {
            let migrations = migrations.ok_or(CliError::NoMigrations)?;
            if plan {
                print_plan(migrations, out).await
            } else {
                let now = now(auth)?;
                let count = pqauth_store_sql::migrate(migrations.driver, migrations.list, now)
                    .await
                    .map_err(CliError::Migration)?;
                writeln!(out, "applied {count} migrations")?;
                Ok(())
            }
        }
        Command::GenerateRootKey => generate_root_key_to(auth.entropy(), out),
        Command::RotateKeys => Err(CliError::NoSigningKeys),
        Command::ListKeys => {
            let current = auth.keyring().current_version();
            for version in auth.keyring().versions() {
                writeln!(out, "version {version}{}", marker(version == current))?;
            }
            Ok(())
        }
        Command::KeyStatus => {
            let statuses = auth.key_status().await.map_err(CliError::Auth)?;
            for status in statuses {
                let noun = if status.rows == 1 { "row" } else { "rows" };
                writeln!(
                    out,
                    "version {}{}: {} {noun}",
                    status.version,
                    marker(status.current),
                    status.rows
                )?;
            }
            Ok(())
        }
    }
}

/// Prints the SQL of each migration that the database did not get. Writes nothing to
/// the database (STO-7).
async fn print_plan(migrations: Migrations<'_>, out: &mut dyn Write) -> Result<(), CliError> {
    let applied = migrations
        .driver
        .applied()
        .await
        .map_err(|error| CliError::Migration(error.into()))?;
    let pending = pqauth_store_sql::plan(migrations.list, &applied).map_err(CliError::Migration)?;
    if pending.is_empty() {
        writeln!(out, "-- the database has all the pqauth migrations")?;
    }
    for migration in pending {
        writeln!(
            out,
            "-- pqauth migration {} {}",
            migration.namespace, migration.version
        )?;
        out.write_all(migration.sql.as_bytes())?;
        if !migration.sql.ends_with('\n') {
            writeln!(out)?;
        }
    }
    Ok(())
}

/// Gives the time of the clock port of `auth`.
fn now(auth: &Auth) -> Result<Timestamp, CliError> {
    let micros = i64::try_from(auth.clock().now().as_micros()).map_err(|_| CliError::Clock)?;
    Timestamp::from_unix_micros(micros).map_err(|_| CliError::Clock)
}

/// Gives the marker of the current root key version.
fn marker(current: bool) -> &'static str {
    if current { " (current)" } else { "" }
}
