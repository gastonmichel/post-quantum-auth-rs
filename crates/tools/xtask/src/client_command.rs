//! The command `client`: writes the generated part of the TypeScript client again (API-11).
//! The text comes from `xtask::client`. This module only writes the file.

use std::path::Path;
use std::process::ExitCode;

/// Runs the command if it is the first argument. Otherwise returns `None`.
pub(crate) fn dispatch() -> Option<ExitCode> {
    (std::env::args().nth(1).as_deref() == Some("client")).then(write)
}

/// Makes the text and writes it to the folder of the client.
fn write() -> ExitCode {
    let file = xtask::client::FILE;
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .join(file);
    let result = xtask::client::generate()
        .and_then(|text| std::fs::write(&path, text).map_err(|error| error.to_string()));
    match result {
        Ok(()) => {
            eprintln!("client: wrote {file} (API-11)");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("client: {error}");
            ExitCode::FAILURE
        }
    }
}
