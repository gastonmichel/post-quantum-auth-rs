//! The local Workers runtime of `cargo xtask test-workers` (QA-3, QA-16).
//!
//! The command builds the test Worker of `crates/tools/worker-tests` and runs its tests with
//! miniflare and workerd, from the wrangler package of the Nix flake. No step downloads a file.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::io::{self, BufRead as _, BufReader};
use std::os::unix::fs::DirBuilderExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

/// The variables that name the tools of worker-build. The shells of the flake set them.
pub const TOOL_VARIABLES: [&str; 3] = ["WASM_BINDGEN_BIN", "WASM_OPT_BIN", "ESBUILD_BIN"];

/// Examines the variables of the tools. worker-build downloads a tool if its variable is not
/// set, or if the file does not exist. Thus the xtask refuses the two conditions (QA-16).
///
/// # Errors
///
/// The text names the variable that is not correct.
pub fn build_tools(variable: impl Fn(&str) -> Option<OsString>) -> Result<(), String> {
    for name in TOOL_VARIABLES {
        let Some(value) = variable(name) else {
            return Err(format!(
                "{name} is not set. Run the command in a shell of the flake."
            ));
        };
        if !Path::new(&value).is_file() {
            return Err(format!(
                "{name} names no file: {}",
                Path::new(&value).display()
            ));
        }
    }
    Ok(())
}

/// Gives the `node_modules` directory of the wrangler package that `path` contains. It has
/// miniflare and workerd.
///
/// # Errors
///
/// `path` has no wrangler, or the package has no such directory.
pub fn node_modules(path: Option<&OsStr>) -> Result<PathBuf, String> {
    let wrangler = path
        .into_iter()
        .flat_map(std::env::split_paths)
        .map(|directory| directory.join("wrangler"))
        .find(|file| file.is_file())
        .ok_or("PATH has no wrangler. Run the command in a shell of the flake.")?;
    let wrangler = wrangler.canonicalize().map_err(|error| error.to_string())?;
    wrangler
        .ancestors()
        .nth(2)
        .map(|package| package.join("lib/node_modules"))
        .filter(|modules| modules.is_dir())
        .ok_or_else(|| format!("the package of {} has no node_modules", wrangler.display()))
}

/// Creates a new directory in `root` that only the current user can open. The name has the
/// identifier of this process and a counter. Thus two runs get two different directories.
///
/// # Errors
///
/// An error of the file system.
pub fn create_run_directory(root: &Path) -> io::Result<PathBuf> {
    for counter in 0_u32.. {
        let path = root.join(format!("pqauth-workers-{}-{counter}", std::process::id()));
        match std::fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::other("no free name for a run directory"))
}

/// One line of `runtime/run.cjs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The size of the test Worker in bytes, and its size after gzip.
    Size {
        /// The size of all the modules.
        size: u64,
        /// The size after gzip.
        compressed: u64,
    },
    /// The names of the selected tests. The event comes before the first result.
    Tests(Vec<String>),
    /// A line that a test gives for the output.
    Note(String),
    /// The result of one test.
    Test {
        /// The name of the test.
        name: String,
        /// The text of the failure.
        error: Option<String>,
    },
    /// All the selected tests have a result.
    End,
    /// A JSON object that is not a correct event.
    Incorrect(String),
}

/// Parses a line of `runtime/run.cjs`. Gives `None` for a text that is not a JSON object, and
/// [`Event::Incorrect`] for an object that is not a correct event.
#[must_use]
pub fn event(line: &str) -> Option<Event> {
    let value: serde_json::Value = serde_json::from_str(line).ok()?;
    if !value.is_object() {
        return None;
    }
    Some(correct_event(&value).unwrap_or_else(|| Event::Incorrect(line.to_owned())))
}

/// Gives the event of a JSON object. Gives `None` if a field has an incorrect type.
fn correct_event(value: &serde_json::Value) -> Option<Event> {
    if let Some(names) = value.get("tests") {
        let names = names.as_array()?.iter();
        let names: Option<Vec<String>> = names.map(|name| Some(name.as_str()?.into())).collect();
        return Some(Event::Tests(names?));
    }
    if let Some(note) = value.get("note") {
        return Some(Event::Note(note.as_str()?.to_owned()));
    }
    if let Some(name) = value.get("test") {
        let error = match value.get("error")? {
            serde_json::Value::Null => None,
            error => Some(error.as_str()?.to_owned()),
        };
        return Some(Event::Test {
            name: name.as_str()?.to_owned(),
            error,
        });
    }
    if let Some(size) = value.get("size") {
        return Some(Event::Size {
            size: size.as_u64()?,
            compressed: value.get("compressed")?.as_u64()?,
        });
    }
    (value.get("end")?.as_bool()?).then_some(Event::End)
}

/// The counts of one run.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Report {
    /// The count of the tests that passed.
    pub passed: usize,
    /// The count of the tests that failed.
    pub failed: usize,
    /// The run gave its end event.
    pub complete: bool,
    /// The selected tests that have no result. `None` before the event [`Event::Tests`].
    waiting: Option<BTreeSet<String>>,
    /// The events that are not correct, or that came at an incorrect moment.
    pub defects: Vec<String>,
}

impl Report {
    /// Adds one event. Each selected test must have exactly one result before the end.
    pub fn add(&mut self, event: &Event) {
        let correct = match event {
            Event::Size { .. } | Event::Note(_) => true,
            Event::Tests(names) => {
                let selected: BTreeSet<String> = names.iter().cloned().collect();
                let correct = selected.len() == names.len() && self.waiting.is_none();
                self.waiting = Some(selected);
                correct
            }
            Event::Test { name, error } => {
                match error {
                    None => self.passed += 1,
                    Some(_) => self.failed += 1,
                }
                self.waiting
                    .as_mut()
                    .is_some_and(|waiting| waiting.remove(name))
            }
            Event::End => {
                let correct = self.waiting.as_ref().is_some_and(BTreeSet::is_empty);
                correct && !std::mem::replace(&mut self.complete, true)
            }
            Event::Incorrect(_) => false,
        };
        if !correct {
            let waiting = &self.waiting;
            self.defects.push(format!(
                "{event:?}, and the tests with no result are {waiting:?}"
            ));
        }
    }

    /// Tells if the run is complete, with one passed test or more, with no failure and with no
    /// defect in its events.
    #[must_use]
    pub fn passed(&self) -> bool {
        self.complete && self.failed == 0 && self.passed > 0 && self.defects.is_empty()
    }
}

/// A command in its own process group. A drop stops each process of the group.
#[derive(Debug)]
pub struct Running {
    child: Child,
    lines: Receiver<String>,
    grace: Duration,
}

impl Running {
    /// Starts `command` with a pipe for its standard input and its standard output. A drop closes
    /// the input, waits for the maximum time `grace`, and then kills the process group.
    ///
    /// # Errors
    ///
    /// The command does not start.
    pub fn start(command: &mut Command, grace: Duration) -> io::Result<Self> {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .process_group(0)
            .spawn()?;
        let (sender, lines) = channel();
        if let Some(output) = child.stdout.take() {
            std::thread::spawn(move || {
                let mut lines = BufReader::new(output).lines().map_while(Result::ok);
                lines.all(|line| sender.send(line).is_ok())
            });
        }
        Ok(Self {
            child,
            lines,
            grace,
        })
    }

    /// Gives the next line of the output. Gives `None` at the end of the output, or if no line
    /// comes in the time `limit`.
    #[must_use]
    pub fn line(&self, limit: Duration) -> Option<String> {
        self.lines.recv_timeout(limit).ok()
    }

    /// Closes the input of the command and waits for its end.
    ///
    /// # Errors
    ///
    /// The command gave an error, or it did not end in the time `grace`.
    pub fn stop(mut self) -> Result<(), String> {
        match self.wait() {
            Some(status) if status.success() => Ok(()),
            Some(status) => Err(format!("the runtime ended with an error: {status}")),
            None => {
                // The drop then kills the group immediately.
                self.grace = Duration::ZERO;
                Err("the runtime did not stop".to_owned())
            }
        }
    }

    fn wait(&mut self) -> Option<ExitStatus> {
        drop(self.child.stdin.take());
        let end = Instant::now() + self.grace;
        loop {
            match self.child.try_wait() {
                Ok(None) if Instant::now() < end => std::thread::sleep(Duration::from_millis(20)),
                Ok(status) => return status,
                Err(_) => return None,
            }
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.wait();
        // The group has the identifier of the child. The command kills no other process.
        let group = self.child.id().to_string();
        let _ = Command::new("sh")
            .args(["-c", "kill -KILL -- \"-$1\" 2>/dev/null", "sh", &group])
            .status();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::{Event, Report, Running, build_tools, create_run_directory, event, node_modules};
    use std::ffi::OsString;
    use std::process::Command;
    use std::time::Duration;

    /// Makes an empty directory for one test.
    fn directory(name: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("pqauth-xtask-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn qa_16_the_build_refuses_a_tool_that_the_shell_does_not_name() {
        let root = directory("tools");
        let tool = root.join("tool");
        std::fs::write(&tool, "").unwrap();
        let present = |_: &str| Some(OsString::from(&tool));
        assert!(build_tools(present).is_ok());
        // worker-build downloads a tool if its variable is not set.
        let unset = |name: &str| present(name).filter(|_| name != "ESBUILD_BIN");
        assert!(build_tools(unset).unwrap_err().contains("ESBUILD_BIN"));
        // It also downloads the tool if the file does not exist.
        let absent = |name: &str| match name {
            "WASM_OPT_BIN" => Some(OsString::from(root.join("absent"))),
            _ => present(name),
        };
        assert!(build_tools(absent).unwrap_err().contains("WASM_OPT_BIN"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn qa_16_miniflare_comes_from_the_wrangler_package_of_the_path() {
        let root = directory("wrangler");
        let (bin, modules) = (root.join("bin"), root.join("lib/node_modules"));
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&modules).unwrap();
        std::fs::write(bin.join("wrangler"), "").unwrap();
        let path = OsString::from(format!("/absent:{}", bin.display()));
        let found = node_modules(Some(&path)).unwrap();
        assert_eq!(found, modules.canonicalize().unwrap());
        assert!(node_modules(Some(&OsString::from("/absent"))).is_err());
        assert!(node_modules(None).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn qa_16_two_runs_at_the_same_time_have_two_private_directories() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = directory("runs");
        let first = create_run_directory(&root).unwrap();
        let second = create_run_directory(&root).unwrap();
        assert_ne!(first, second);
        let mode = std::fs::metadata(&first).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn qa_16_a_line_of_the_runtime_is_an_event() {
        let size = event(r#"{"size": 10, "compressed": 4}"#);
        assert_eq!(
            size,
            Some(Event::Size {
                size: 10,
                compressed: 4
            })
        );
        let passed = event(r#"{"test": "a", "error": null}"#);
        assert_eq!(
            passed,
            Some(Event::Test {
                name: "a".into(),
                error: None
            })
        );
        let failed = event(r#"{"test": "a", "error": "b"}"#);
        assert_eq!(
            failed,
            Some(Event::Test {
                name: "a".into(),
                error: Some("b".into())
            })
        );
        let note = event(r#"{"note": "c"}"#);
        assert_eq!(note, Some(Event::Note("c".into())));
        assert_eq!(event(r#"{"end": true}"#), Some(Event::End));
        assert_eq!(event("a warning"), None);
    }

    #[test]
    fn qa_16_a_run_passes_only_with_an_end_and_no_failure() {
        let test = |error: Option<&str>| Event::Test {
            name: "a".into(),
            error: error.map(Into::into),
        };
        let report = |events: Vec<Event>| {
            let mut report = Report::default();
            for event in &events {
                report.add(event);
            }
            report.passed()
        };
        let selected = || Event::Tests(vec!["a".into()]);
        assert!(report(vec![selected(), test(None), Event::End]));
        assert!(!report(vec![selected(), test(Some("b")), Event::End]));
        assert!(!report(vec![selected(), test(None)]));
        // A filter that selects no test is an error of the person that runs the command.
        assert!(!report(vec![Event::Tests(vec![]), Event::End]));
    }

    #[test]
    fn qa_16_each_selected_test_has_exactly_one_result() {
        let tests = |names: &[&str]| Event::Tests(names.iter().map(|&name| name.into()).collect());
        let test = |name: &str| Event::Test {
            name: name.into(),
            error: None,
        };
        let passed = |events: &[Event]| {
            let mut report = Report::default();
            for event in events {
                report.add(event);
            }
            report.passed()
        };
        let both = tests(&["a", "b"]);
        assert!(passed(&[both.clone(), test("a"), test("b"), Event::End]));
        // The result of b is absent.
        assert!(!passed(&[both.clone(), test("a"), Event::End]));
        assert!(!passed(&[both.clone(), test("a"), test("a"), Event::End]));
        assert!(!passed(&[
            both.clone(),
            test("a"),
            test("b"),
            test("a"),
            Event::End
        ]));
        assert!(!passed(&[
            both.clone(),
            test("a"),
            test("b"),
            test("c"),
            Event::End
        ]));
        assert!(!passed(&[
            both.clone(),
            test("a"),
            test("b"),
            Event::End,
            Event::End
        ]));
        assert!(!passed(&[test("a"), tests(&["a"]), Event::End]));
        assert!(!passed(&[test("a"), Event::End]));
        assert!(!passed(&[
            tests(&["a"]),
            tests(&["a"]),
            test("a"),
            Event::End
        ]));
        assert!(!passed(&[tests(&["a", "a"]), test("a"), Event::End]));
        let incorrect = Event::Incorrect("{}".into());
        assert!(!passed(&[
            both,
            test("a"),
            test("b"),
            incorrect,
            Event::End
        ]));
    }

    #[test]
    fn qa_16_an_incorrect_event_is_not_a_passed_test() {
        for line in [
            r#"{"test": "a", "error": 5}"#,
            r#"{"test": "a", "error": {"text": "b"}}"#,
            r#"{"test": "a"}"#,
            r#"{"test": 1, "error": null}"#,
            r#"{"tests": ["a", 1]}"#,
            r#"{"size": "10", "compressed": 4}"#,
            r#"{"end": false}"#,
            r#"{"other": 1}"#,
        ] {
            assert_eq!(event(line), Some(Event::Incorrect(line.into())), "{line}");
        }
        let tests = event(r#"{"tests": ["a", "b"]}"#);
        assert_eq!(tests, Some(Event::Tests(vec!["a".into(), "b".into()])));
    }

    #[test]
    fn qa_16_a_dropped_run_stops_each_process_of_its_group() {
        // The script starts a child, writes its process identifier, and ignores its input.
        let mut command = Command::new("sh");
        command.args(["-c", "sleep 600 & echo $!; wait"]);
        let running = Running::start(&mut command, Duration::ZERO).unwrap();
        let child: u32 = running
            .line(Duration::from_secs(60))
            .unwrap()
            .parse()
            .unwrap();
        assert!(crate::postgres::process_is_alive(child));
        drop(running);
        // A killed process stays in the table until its new parent reads its status.
        let stopped = (0..1000).any(|_| {
            std::thread::sleep(Duration::from_millis(10));
            !crate::postgres::process_is_alive(child)
        });
        assert!(stopped);
    }
}
