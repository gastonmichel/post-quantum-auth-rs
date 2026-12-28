//! The commands of pqauth that the application adds to its own binary (PLT-3).
//!
//! pqauth publishes no binary. The application parses its arguments with
//! [`Command::parse`] and runs the command with the same [`Auth`](pqauth_core::Auth) value that
//! its server uses. Thus a command sees the same features, tables and settings
//! as the server. [`Command::parse`] uses the prefix `auth`.
//! [`Command::parse_with_prefix`] uses the prefix that the application selects.
//!
//! The crate parses the arguments with first-party code. It reads no
//! environment variable and no configuration file (ARC-10). A [`ParseError`] does
//! not contain the text of an argument, because an argument can be a secret. It
//! gives the position of the argument.
//!
//! The command `migrate` gets the migrations of the store from the application in a
//! [`Migrations`] value, because the kernel does not depend on a store crate (WS-2).
//! Thus the application runs this command with [`run_with`]. `auth migrate --plan`
//! prints all the statements that `auth migrate` runs: the transactions, the schema
//! statements of Postgres (STO-16), each migration and its row in `pqauth_migrations`.
//! Thus a database that an external tool migrates with the plan passes the check at
//! startup.
//!
//! `auth keys status` adds the counts of each feature that stores a root key version
//! (CRY-3). For example, the credentials feature counts the password rows of each
//! pepper version (CRY-9).
//!
//! This is a sketch of the main function of an application on Postgres:
//!
//! ```ignore
//! let args = std::env::args_os().skip(1);                  // myapp auth migrate --plan
//! let command = pqauth_cli::Command::parse(args)?;         // None: not an auth command
//! // Or: pqauth_cli::Command::parse_with_prefix("identity", args)?
//! if let Some(pqauth_cli::Command::GenerateRootKey) = command {
//!     return Ok(pqauth_cli::generate_root_key()?);         // runs before a root key exists
//! }
//! let store = PgStore::new(pool);
//! let auth = build_auth(store.clone())?;                   // the same value that the server uses
//! if let Some(command) = command {
//!     let migrations = pqauth_cli::Migrations::new(&store, pqauth_store_postgres::MIGRATIONS);
//!     let mut out = std::io::stdout();
//!     return Ok(pqauth_cli::run_with(command, &auth, Some(migrations), &mut out).await?);
//! }
//! ```
//!
//! The commands of this release are `auth migrate [--plan]`, `auth keys generate-root`,
//! `auth keys list`, `auth keys status`, `auth keys add --kms <identifier>`,
//! `auth keys rotate`, `auth keys revoke <kid>`, `auth admin create <email>` and
//! `auth oauth apple-secret`.
//! The parser gives [`ParseError::NotAvailable`] for the other commands of PLT-3.
//!
//! `auth keys add`, `auth keys rotate` and `auth keys revoke` operate on the signing keys of
//! the tokens feature (TOK-2). With no tokens feature, they give
//! [`CliError::NoSigningKeys`]. With this feature, `auth keys list` also prints each signing key and the exact size of a sample
//! access token. Compare this size with the limit of each proxy (TOK-5).
//!
//! `auth keys add --kms <identifier>` registers a key that an external signer holds, for
//! example AWS KMS or Google Cloud KMS, and prints its `kid` (CRY-13). The operator makes the
//! key first. The new key follows the rotation of TOK-2. With no external signer in the
//! configuration of the tokens feature, the command gives [`CliError::NoExternalSigner`].
//! If the signer refuses the key, or if it does not answer, the text of the error says so.
//!
//! `auth admin create` gives the role `admin` to an account that exists (ADM-4). If no account
//! has the address, it creates a user with this role and sends the link to set a password. With
//! no credentials feature, it sends no message, and the output says so. With no admin feature, the
//! command gives [`CliError::NoAdministrators`]. If the account is deleted, it gives
//! [`CliError::AccountDeleted`].
//!
//! If the address of the account is not verified and the user has no method to sign in, the
//! command gives the role and sends the link again. If this user has a method to sign in, or with
//! no credentials feature, the command gives [`CliError::AddressNotVerified`].
//!
//! `auth oauth apple-secret` reads the client secret of Apple from the standard input, and prints
//! its end time and the number of days that remain (OAC-15). It fails if the secret expired, or if
//! fewer than 30 days remain. Run it each day, for example in a scheduled job, and rotate the
//! secret before its end. It never prints the secret, and it never gets the secret from an
//! argument.
//!
//! Only `auth keys generate-root` prints a secret: the new root key.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

mod command;
mod run;

pub use command::{AccountEmail, Command, ExternalKeyName, KeyId, ParseError};
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub use run::generate_root_key;
pub use run::{CliError, Migrations, check_apple_secret, generate_root_key_to, run, run_with};
