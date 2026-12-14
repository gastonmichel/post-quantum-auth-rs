//! The commands of pqauth that the application adds to its own binary (PLT-3).
//!
//! pqauth publishes no binary. The application parses its arguments with
//! [`Command::parse`] and runs the command with the same [`Auth`] value that
//! its server uses. Thus a command sees the same features, tables and settings
//! as the server.
//!
//! The crate parses the arguments with first-party code. It reads no
//! environment variable and no configuration file (ARC-10).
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

pub use command::{Command, ParseError};
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub use run::generate_root_key;
pub use run::{CliError, Migrations, generate_root_key_to, run, run_with};
