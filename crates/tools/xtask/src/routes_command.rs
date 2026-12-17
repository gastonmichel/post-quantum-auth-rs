//! The command `check-routes` (QA-15). The decision is in `xtask::routes`.
//! This module only reads the files and the route table of the code.

use pqauth_core::route::Route;
use std::path::Path;
use std::process::ExitCode;
use xtask::records_files::{files, read};

/// The committed list of the routes of the spec that the code does not have, relative to
/// the workspace root.
const LIST: &str = "crates/tools/xtask/routes-without-code.txt";

/// Runs the command if it is the first argument. Otherwise returns `None`.
pub(crate) fn dispatch() -> Option<ExitCode> {
    (std::env::args().nth(1).as_deref() == Some("check-routes")).then(|| match scan() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("check-routes: {error}");
            ExitCode::FAILURE
        }
    })
}

/// Reads the spec, the route table of all the features and the list, and examines them.
fn scan() -> Result<ExitCode, String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let mut spec = Vec::new();
    for page in files(&root.join("spec"), "html")? {
        let routes = xtask::routes::parse_routes(&read(&page)?)
            .map_err(|error| format!("{}: {error}", page.display()))?;
        spec.extend(routes);
    }
    let auth = xtask::openapi::auth()?;
    let name = |route: &Route| {
        let method = format!("{:?}", route.method).to_uppercase();
        format!("{method} {}", route.path)
    };
    let mut code: Vec<String> = auth.kernel_routes().map(name).collect();
    code.extend(auth.routes().map(name));
    let problems = xtask::routes::check(&spec, &code, &read(&root.join(LIST))?);
    eprintln!(
        "check-routes: {} routes in the tables of the spec, {} routes in the code",
        spec.len(),
        code.len()
    );
    if problems.is_empty() {
        eprintln!("check-routes: the spec and the code have the same routes (QA-15)");
        return Ok(ExitCode::SUCCESS);
    }
    for problem in &problems {
        eprintln!("check-routes: {problem:?}");
    }
    Ok(ExitCode::FAILURE)
}
