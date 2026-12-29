//! The commands that run (PLT-3).

use core::fmt;
use std::io::{self, Read, Write};

use pqauth_core::contracts::{AddedAdministrator, SigningKeys};
use pqauth_core::keys::{SigningKeyInfo, SigningKeyState};
use pqauth_core::ports::{Clock, Entropy};
use pqauth_core::signer::SignerError;
use pqauth_core::{Auth, AuthError, Cx};
use pqauth_oauth_client::apple::AppleClientSecret;
use pqauth_store_sql::{Migration, MigrationDriver, MigrationError};
use pqauth_types::{Email, Timestamp};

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
    /// The command needs signing keys, but the application has no tokens feature (TOK-2).
    NoSigningKeys,
    /// The command `keys add` needs an external signer, but the tokens feature has none (CRY-13).
    NoExternalSigner,
    /// The command needs the admin feature, but the application does not have it (ADM-4).
    NoAdministrators,
    /// A deleted account has the address of the command `admin create` (ADM-4).
    AccountDeleted,
    /// The account with the address of the command `admin create` did not verify it, and the
    /// command cannot send the link to set a first password (ADM-4).
    AddressNotVerified,
    /// The kernel failed. If the external signer refused the key of `keys add`, or did not
    /// answer, the text says so (CRY-13).
    Auth(AuthError),
    /// The migration runner failed (STO-7).
    Migration(MigrationError),
    /// The clock port gave a time that is not valid.
    Clock,
    /// The command cannot read its input.
    Input(io::Error),
    /// The input of `oauth apple-secret` is not a client secret of Apple (OAC-15).
    NotAClientSecret,
    /// The client secret of Apple ends in fewer than 30 days (OAC-15).
    ClientSecretEndsSoon {
        /// The number of complete days that remain.
        days: u64,
    },
    /// The client secret of Apple expired (OAC-15).
    ClientSecretExpired,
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
                "the auth command is not available: the application has no tokens feature",
            ),
            Self::NoExternalSigner => f.write_str(
                "the auth command keys add is not available: the tokens feature has no external \
                 signer. Set the signer in the configuration of the tokens feature",
            ),
            Self::NoAdministrators => f.write_str(
                "the auth command is not available: the application has no admin feature",
            ),
            Self::AccountDeleted => f.write_str(
                "a deleted account has this address: the command wrote nothing. Restore the \
                 account, or purge it, and run the command again",
            ),
            Self::AddressNotVerified => f.write_str(
                "an account has this address, but the address is not verified: the command wrote \
                 nothing, because a different person can have this account",
            ),
            // Only `keys add` gives an error of the signer (CRY-13).
            Self::Auth(error) => match signer_error(error) {
                Some(SignerError::Refused) => f.write_str(
                    "the signer refused the key: the command wrote nothing. Examine the \
                     identifier, the algorithm and the permissions of the key",
                ),
                Some(SignerError::Unavailable) => f.write_str(
                    "the signer is not available: the command wrote nothing. Examine the \
                     connection and the credentials of the signer, and run the command again",
                ),
                _ => write!(f, "the auth command failed: {error}"),
            },
            Self::Migration(error) => fmt::Display::fmt(error, f),
            Self::Clock => f.write_str("the clock gave a time that is not valid"),
            Self::Input(error) => write!(f, "the auth command cannot read its input: {error}"),
            Self::NotAClientSecret => f.write_str(
                "the input is not a client secret of Apple: an ES256 JWT with the issuer of Apple \
                 in aud, a Services ID in sub and an end time in exp",
            ),
            Self::ClientSecretEndsSoon { days } => write!(
                f,
                "the client secret of Apple ends in {days} days: make a new secret and deploy it"
            ),
            Self::ClientSecretExpired => f.write_str(
                "the client secret of Apple expired: each sign-in with Apple fails. Make a new \
                 secret and deploy it",
            ),
        }
    }
}

impl std::error::Error for CliError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Output(error) | Self::Input(error) => Some(error),
            Self::Auth(error) => Some(error),
            Self::Migration(error) => Some(error),
            _ => None,
        }
    }
}

/// Gives the error of the external signer, if it is the source of `error` (CRY-13).
fn signer_error(error: &AuthError) -> Option<&SignerError> {
    std::error::Error::source(error)?.downcast_ref()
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

/// The longest input of `oauth apple-secret` in bytes. A client secret of Apple has less than
/// 400 bytes.
const MAX_APPLE_SECRET: u64 = 4096;

/// The number of days that the client secret of Apple must have at minimum (OAC-15).
const APPLE_SECRET_DAYS: u64 = 30;

/// The number of seconds in one day.
const DAY: u64 = 86_400;

/// Runs `auth oauth apple-secret`: reads the client secret of Apple from `input`, and writes its
/// end time and the number of days that remain to `out` (OAC-15). `clock` gives the time.
///
/// The command reads the JWT with the reader of the builder of `pqauth-oauth-client`. It does
/// not verify the signature. It never writes the JWT. Give the JWT on the standard input, not
/// in an argument, because the history of the shell keeps the arguments.
///
/// # Errors
///
/// Returns [`CliError::NotAClientSecret`] if the input is not a client secret of Apple,
/// [`CliError::ClientSecretExpired`] if the secret expired, and
/// [`CliError::ClientSecretEndsSoon`] if fewer than 30 days remain. The application must stop
/// with an exit status that is not zero for each error.
pub fn check_apple_secret(
    clock: &dyn Clock,
    input: &mut dyn Read,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let mut bytes = Vec::new();
    input
        .take(MAX_APPLE_SECRET + 1)
        .read_to_end(&mut bytes)
        .map_err(CliError::Input)?;
    // The limit applies before the trim. Thus no text can follow a correct JWT.
    if bytes.len() > usize::try_from(MAX_APPLE_SECRET).unwrap_or(usize::MAX) {
        return Err(CliError::NotAClientSecret);
    }
    let text = core::str::from_utf8(&bytes).map_err(|_| CliError::NotAClientSecret)?;
    let secret = AppleClientSecret::parse(text.trim()).map_err(|_| CliError::NotAClientSecret)?;
    let exp = secret.expires_at();
    let end = i64::try_from(exp)
        .ok()
        .and_then(|seconds| seconds.checked_mul(1_000_000))
        .and_then(|micros| Timestamp::from_unix_micros(micros).ok())
        .ok_or(CliError::NotAClientSecret)?;
    let now = clock.now().as_secs();
    if exp <= now {
        writeln!(out, "the client secret of Apple ended at {end}")?;
        return Err(CliError::ClientSecretExpired);
    }
    let days = (exp - now) / DAY;
    writeln!(
        out,
        "the client secret of Apple ends at {end} ({days} days)"
    )?;
    if days < APPLE_SECRET_DAYS {
        return Err(CliError::ClientSecretEndsSoon { days });
    }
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
            let now = now(auth)?;
            if plan {
                print_plan(migrations, now, out).await
            } else {
                let count = pqauth_store_sql::migrate(migrations.driver, migrations.list, now)
                    .await
                    .map_err(CliError::Migration)?;
                writeln!(out, "applied {count} migrations")?;
                Ok(())
            }
        }
        Command::GenerateRootKey => generate_root_key_to(auth.entropy(), out),
        Command::ListKeys => {
            let cx = Cx::system(auth);
            // The command reads all the values first. Thus an error prints no part of a list.
            let signing = match auth.contracts().signing_keys() {
                Some(keys) => Some((
                    keys.list(&cx).await.map_err(CliError::Auth)?,
                    keys.sample_token_len(&cx).await.map_err(CliError::Auth)?,
                )),
                None => None,
            };
            let current = auth.keyring().current_version();
            for version in auth.keyring().versions() {
                writeln!(out, "version {version}{}", marker(version == current))?;
            }
            if let Some((keys, size)) = signing {
                for key in &keys {
                    print_signing_key(key, out)?;
                }
                writeln!(out, "sample access token: {size} bytes")?;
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
        Command::AddSigningKey(name) => {
            let cx = Cx::system(auth);
            let key = signing_keys(auth)?
                .register(&cx, name.as_str())
                .await
                .map_err(CliError::Auth)?
                .ok_or(CliError::NoExternalSigner)?;
            print_signing_key(&key, out)
        }
        Command::RotateSigningKey => {
            let cx = Cx::system(auth);
            let key = signing_keys(auth)?
                .rotate(&cx)
                .await
                .map_err(CliError::Auth)?;
            print_signing_key(&key, out)
        }
        Command::RevokeSigningKey(kid) => {
            let cx = Cx::system(auth);
            signing_keys(auth)?
                .revoke(&cx, kid.as_str())
                .await
                .map_err(CliError::Auth)?;
            writeln!(out, "revoked signing key {}", kid.as_str())?;
            Ok(())
        }
        Command::CreateAdministrator(email) => {
            let cx = Cx::system(auth);
            let administrators = auth
                .contracts()
                .administrators()
                .ok_or(CliError::NoAdministrators)?;
            let added = administrators
                .add(&cx, &Email::new(email.as_str()))
                .await
                .map_err(CliError::Auth)?;
            print_administrator(added, out)
        }
        Command::CheckAppleSecret => check_apple_secret(auth.clock(), &mut io::stdin(), out),
    }
}

/// Prints what `admin create` did (ADM-4). The text does not have the address.
fn print_administrator(added: AddedAdministrator, out: &mut dyn Write) -> Result<(), CliError> {
    let text = match added {
        AddedAdministrator::Done => "the account has the role admin",
        AddedAdministrator::Created { link_sent: true } => {
            "created the account with the role admin, and sent the link to set a password"
        }
        AddedAdministrator::Created { link_sent: false } => {
            "created the account with the role admin, but no message was sent: the application \
             has no credentials feature, or its mailer failed"
        }
        AddedAdministrator::Invited { link_sent: true } => {
            "the account has the role admin, and the command sent the link to set a first password \
             again"
        }
        AddedAdministrator::Invited { link_sent: false } => {
            "the account has the role admin, but no message was sent: the mailer failed. Run the \
             command again"
        }
        AddedAdministrator::Deleted => return Err(CliError::AccountDeleted),
        AddedAdministrator::NotVerified => return Err(CliError::AddressNotVerified),
    };
    writeln!(out, "{text}")?;
    Ok(())
}

/// Gives the management of the signing keys of the tokens feature (TOK-2).
fn signing_keys(auth: &Auth) -> Result<&dyn SigningKeys, CliError> {
    auth.contracts()
        .signing_keys()
        .ok_or(CliError::NoSigningKeys)
}

/// Prints the identifier, the state and the time of one signing key. The line has no secret.
fn print_signing_key(key: &SigningKeyInfo, out: &mut dyn Write) -> Result<(), CliError> {
    let (text, at) = match (key.state, key.retire_at) {
        (SigningKeyState::Retiring | SigningKeyState::Retired, Some(at)) => ("stopped at", at),
        _ => ("signs from", key.activate_at),
    };
    let (kid, state) = (&key.kid, key.state.as_str());
    writeln!(out, "signing key {kid}: {state}, {text} {at}")?;
    Ok(())
}

/// Prints all the statements that `migrate` runs for the migrations that the database did
/// not get, with the time `now` of the clock port. Writes nothing to the database (PLT-3,
/// STO-7).
async fn print_plan(
    migrations: Migrations<'_>,
    now: Timestamp,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let applied = migrations
        .driver
        .applied()
        .await
        .map_err(|error| CliError::Migration(error.into()))?;
    let pending = pqauth_store_sql::plan(migrations.list, &applied).map_err(CliError::Migration)?;
    if pending.is_empty() {
        writeln!(out, "-- the database has all the pqauth migrations")?;
        return Ok(());
    }
    let script = migrations.driver.plan_script(&pending, now);
    out.write_all(script.as_bytes())?;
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
