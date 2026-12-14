//! The command `openapi`: writes the committed `OpenAPI` document again (API-10).
//! The document comes from `xtask::openapi`. This module only writes the file.

use std::path::Path;
use std::process::ExitCode;

/// Runs the command if it is the first argument. Otherwise returns `None`.
pub(crate) fn dispatch() -> Option<ExitCode> {
    (std::env::args().nth(1).as_deref() == Some("openapi")).then(write)
}

/// Makes the document and writes it to the workspace root.
fn write() -> ExitCode {
    let file = xtask::openapi::FILE;
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .join(file);
    let result = xtask::openapi::generate()
        .and_then(|text| std::fs::write(&path, text).map_err(|error| error.to_string()));
    match result {
        Ok(()) => {
            eprintln!("openapi: wrote {file} (API-10)");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("openapi: {error}");
            ExitCode::FAILURE
        }
    }
}
