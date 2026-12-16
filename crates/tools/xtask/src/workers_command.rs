//! The command `cargo xtask test-workers` (QA-3, QA-16).

use std::ffi::OsString;
use std::path::Path;
use std::process::{Command, ExitCode};
use std::time::Duration;
use xtask::workers::{self, Event, Report, Running};

/// The script gives each test a maximum of 60 seconds. Thus a longer silence is a defect.
const SILENCE: Duration = Duration::from_secs(90);

/// The time that the runtime has for its own stop.
const GRACE: Duration = Duration::from_secs(10);

/// The time that `remote.cjs` has for one step with no event, and for the deletion of its resources.
/// Each command of wrangler has a limit of 2 minutes, and a deletion has 3 tries.
const REMOTE: Duration = Duration::from_mins(15);

/// Runs the command if the arguments name it. Gives `None` for other commands.
pub(crate) fn dispatch() -> Option<ExitCode> {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let (remote, filter) = match args.as_slice() {
        [command] if command == "test-workers" => (false, OsString::new()),
        [command, option] if command == "test-workers" && option == "--remote" => {
            (true, OsString::new())
        }
        [command, filter] if command == "test-workers" => (false, filter.clone()),
        [command, option, filter] if command == "test-workers" && option == "--remote" => {
            (true, filter.clone())
        }
        _ => return None,
    };
    Some(match test_workers(remote, &filter) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("xtask test-workers: {error}");
            ExitCode::FAILURE
        }
    })
}

/// Deletes the directory of the run.
struct RunDirectory(std::path::PathBuf);

impl Drop for RunDirectory {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(&self.0) {
            eprintln!(
                "xtask test-workers: cannot delete {}: {error}",
                self.0.display()
            );
        }
    }
}

/// Builds the test Worker, starts the runtime, and prints the result of each test. The runtime
/// always stops before the function gives its result.
///
/// If `remote` is true, `remote.cjs` runs the tests on the real service. Its first comment tells
/// how a person uses it. CI must never use it.
fn test_workers(remote: bool, filter: &OsString) -> Result<bool, String> {
    let text = |error: std::io::Error| error.to_string();
    workers::build_tools(|name| std::env::var_os(name))?;
    let modules = workers::node_modules(std::env::var_os("PATH").as_deref())?;
    let run = workers::create_run_directory(&std::env::temp_dir()).map_err(text)?;
    let run = RunDirectory(run);
    let package = Path::new(env!("CARGO_MANIFEST_DIR")).join("../worker-tests");
    let build = run.0.join("build");
    let status = Command::new("worker-build")
        .args(["--release", "--out-dir"])
        .args([&build, &package])
        .args(["--", "--locked"])
        .status()
        .map_err(|error| format!("worker-build did not start: {error}"))?;
    if !status.success() {
        return Err(format!("worker-build failed: {status}"));
    }
    // The runtime writes only in the directory of the run.
    let home = run.0.join("home");
    std::fs::create_dir(&home).map_err(text)?;
    let (script, silence, grace) = if remote {
        ("runtime/remote.cjs", REMOTE, REMOTE)
    } else {
        ("runtime/run.cjs", SILENCE, GRACE)
    };
    let mut command = Command::new("node");
    command
        .arg(package.join(script))
        .args([build.as_os_str(), filter])
        .current_dir(&home)
        .env("NODE_PATH", modules)
        .env("TMPDIR", &home);
    if !remote {
        command.env("HOME", &home);
    }
    let running = Running::start(&mut command, grace)
        .map_err(|error| format!("node did not start: {error}"))?;
    let report = report(&running, silence);
    let stopped = running.stop();
    let result = if report.passed() && stopped.is_ok() {
        "ok"
    } else {
        "FAILED"
    };
    eprintln!(
        "\ntest result: {result}. {} passed; {} failed",
        report.passed, report.failed
    );
    for defect in &report.defects {
        eprintln!("an event is not correct: {defect}");
    }
    stopped?;
    if !report.complete {
        return Err("the runtime stopped before the last test".to_owned());
    }
    Ok(report.passed())
}

/// Prints each event and gives the counts.
fn report(running: &Running, silence: Duration) -> Report {
    let mut report = Report::default();
    while let Some(line) = running.line(silence) {
        let Some(event) = workers::event(&line) else {
            eprintln!("{line}");
            continue;
        };
        report.add(&event);
        match event {
            Event::Size { size, compressed } => {
                eprintln!("the test Worker: {size} bytes, {compressed} bytes with gzip\n");
            }
            Event::Test { name, error: None } => eprintln!("test {name} ... ok"),
            Event::Test {
                name,
                error: Some(error),
            } => {
                eprintln!("test {name} ... FAILED\n    {error}");
            }
            Event::Note(note) => eprintln!("    note: {note}"),
            Event::Tests(_) | Event::Incorrect(_) => {}
            Event::End => break,
        }
    }
    report
}
