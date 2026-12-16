//! `remote.cjs` with a fake `wrangler` and a fake network (QA-16). No test connects to
//! Cloudflare, waits for a real clock or reads the sign-in of a person.
#![allow(clippy::unwrap_used)]

use std::ffi::OsString;
use std::io::{BufRead as _, BufReader, Read as _};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The account of the tests. No output and no argument must have it.
const ACCOUNT: &str = "0123456789abcdef0123456789abcdef";

const SKIPPED: &str = "sto_17_d1_refuses_no_statement_of_a_migration";

/// A directory with the fake `wrangler` and the files that control it.
struct Fake(PathBuf);

/// What one run did.
struct Run {
    /// The lines of the standard output.
    events: Vec<String>,
    /// The standard error.
    text: String,
    success: bool,
    /// The commands and the requests, with `NAME` for the random name.
    log: Vec<String>,
    name: String,
}

impl Fake {
    fn new(name: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("pqauth-remote-test-{}-{name}", std::process::id()));
        for directory in ["bin", "home", "tmp", "build"] {
            std::fs::create_dir_all(root.join(directory)).unwrap();
        }
        std::fs::copy(fakes().join("wrangler"), root.join("bin/wrangler")).unwrap();
        std::fs::write(root.join("build/index.js"), "").unwrap();
        std::fs::write(root.join("build/index_bg.wasm"), "").unwrap();
        let fake = Self(root);
        fake.set("tests", &format!("one\n{SKIPPED}\nfails"));
        fake
    }

    /// Writes a file that controls the fakes.
    fn set(&self, name: &str, text: &str) {
        std::fs::write(self.0.join(name), text).unwrap();
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.0.join(name)).unwrap_or_default()
    }

    fn command(&self, filter: &str) -> Command {
        let mut path = OsString::from(self.0.join("bin"));
        path.push(":");
        path.push(std::env::var_os("PATH").unwrap());
        let script = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../worker-tests/runtime")
            .join("remote.cjs");
        let mut command = Command::new("node");
        command
            .arg("--require")
            .arg(fakes().join("preload.cjs"))
            .arg(script)
            .args([self.0.join("build").as_os_str(), filter.as_ref()])
            .current_dir(self.0.join("home"))
            .process_group(0)
            .env("PATH", path)
            .env("HOME", self.0.join("home"))
            .env("TMPDIR", self.0.join("tmp"))
            .env("FAKE", &self.0)
            .env("CLOUDFLARE_ACCOUNT_ID", ACCOUNT)
            .env("CLOUDFLARE_ENV", "production")
            .env("WRANGLER_CI_OVERRIDE_NAME", "different")
            .env("CLAUDECODE", "1")
            .env("CLOUDFLARE_API_TOKEN", "the token of the person")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn run(&self) -> Run {
        self.wait(self.command(""), None)
    }

    /// Waits for the end of `command`. Closes its input after the first line that contains
    /// `close`.
    fn wait(&self, mut command: Command, close: Option<&str>) -> Run {
        let mut child = command.spawn().unwrap();
        let mut input = child.stdin.take();
        let mut error = child.stderr.take().unwrap();
        let text = std::thread::spawn(move || {
            let mut text = String::new();
            error.read_to_string(&mut text).unwrap();
            text
        });
        let mut events = Vec::new();
        for line in BufReader::new(child.stdout.take().unwrap()).lines() {
            events.push(line.unwrap());
            let last = events.last().unwrap();
            if close.is_some_and(|close| last.contains(close)) {
                drop(input.take());
            }
        }
        let success = child.wait().unwrap().success();
        let log = self.read("log");
        let name = log
            .split_whitespace()
            .find(|word| word.starts_with("pqauth-test-"))
            .unwrap_or("no name")
            .to_owned();
        Run {
            events,
            text: text.join().unwrap(),
            success,
            log: log.replace(&name, "NAME").lines().map(Into::into).collect(),
            name,
        }
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fakes() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fake")
}

const CREATE: [&str; 3] = [
    "wrangler d1 create NAME",
    "wrangler secret put TEST_SECRET --name NAME",
    "wrangler deploy",
];
const DELETE: [&str; 2] = [
    "wrangler delete --name NAME --force",
    "wrangler d1 delete NAME --skip-confirmation",
];

#[test]
fn qa_16_a_remote_run_creates_one_database_and_one_worker_and_deletes_them() {
    let fake = Fake::new("run");
    let run = fake.run();
    let requests = [
        "request /tests",
        "request /clean",
        "request /tests/one",
        "request /clean",
        "request /tests/fails",
    ];
    assert_eq!(
        run.log,
        [&CREATE[..], &requests, &DELETE].concat(),
        "{}",
        run.text
    );
    let expected = [
        r#"{"tests":["one","fails"]}"#,
        r#"{"test":"one","error":null}"#,
        r#"{"note":"a note"}"#,
        r#"{"test":"fails","error":"the test failed"}"#,
        r#"{"end":true}"#,
    ];
    assert_eq!(run.events, expected);
    assert!(run.success, "{}", run.text);
    let suffix = run.name.strip_prefix("pqauth-test-").unwrap();
    assert_eq!(suffix.len(), 16, "{suffix}");
    assert!(
        run.text.contains(&format!("{SKIPPED} ... skipped")),
        "{}",
        run.text
    );
}

/// The run must end with the deletion of the resources, with an error and with no end event.
fn examine_failed_run(run: &Run) {
    let deleted = run.log.len().checked_sub(DELETE.len()).unwrap();
    assert_eq!(run.log.get(deleted..).unwrap(), DELETE, "{}", run.text);
    assert!(!run.events.contains(&r#"{"end":true}"#.to_owned()));
    assert!(!run.success, "{}", run.text);
}

#[test]
fn qa_16_a_remote_run_shows_what_it_created_and_deleted() {
    let fake = Fake::new("summary");
    let run = fake.run();
    for action in ["created", "deleted"] {
        for resource in [
            "the D1 database",
            "the Worker with its Durable Object TestObject",
        ] {
            let line = format!("{action}: {resource}: {}", run.name);
            assert!(run.text.contains(&line), "{line}\n{}", run.text);
        }
    }
}

#[test]
fn qa_16_a_failed_deploy_deletes_the_worker_and_the_database() {
    let fake = Fake::new("deploy");
    fake.set("fail", "deploy\n");
    let run = fake.run();
    assert_eq!(run.log, [&CREATE[..], &DELETE].concat(), "{}", run.text);
    examine_failed_run(&run);
    assert!(
        run.text.contains("the fake wrangler failed"),
        "{}",
        run.text
    );
}

/// The service can create the resource and then give an error. Thus the script also tries to
/// delete a resource whose creation failed. It creates nothing more.
#[test]
fn qa_16_a_failed_creation_is_also_deleted() {
    let fake = Fake::new("create");
    fake.set("fail", "d1 create\n");
    let run = fake.run();
    assert_eq!(run.log, [CREATE[0], DELETE[1]], "{}", run.text);
    assert!(!run.success);
    let fake = Fake::new("secret");
    fake.set("fail", "secret put\n");
    let run = fake.run();
    assert_eq!(run.log, [&CREATE[..2], &DELETE].concat(), "{}", run.text);
    assert!(!run.success);
}

#[test]
fn qa_16_a_signal_in_a_test_deletes_the_worker_and_the_database() {
    for signal in ["SIGTERM", "SIGINT", "SIGHUP"] {
        let fake = Fake::new(signal);
        fake.set("hang", "/tests/one");
        fake.set("kill", signal);
        let run = fake.run();
        examine_failed_run(&run);
        assert!(!run.log.contains(&"request /tests/fails".to_owned()));
    }
}

/// The creation completes first. Then the script deletes the database and creates no Worker.
#[test]
fn qa_16_a_signal_in_a_creation_deletes_the_database() {
    let fake = Fake::new("signal-create");
    fake.set("signal", "d1 create\n");
    let run = fake.run();
    assert_eq!(run.log, [CREATE[0], DELETE[1]], "{}", run.text);
    assert!(!run.success);
    let fake = Fake::new("signal-secret");
    fake.set("signal", "secret put\n");
    let run = fake.run();
    assert_eq!(run.log, [&CREATE[..2], &DELETE].concat(), "{}", run.text);
}

#[test]
fn qa_16_a_signal_in_a_deletion_does_not_stop_the_deletion() {
    let fake = Fake::new("signal-delete");
    fake.set("signal", "delete\n");
    let run = fake.run();
    let deletions: Vec<&String> = run
        .log
        .iter()
        .filter(|line| line.contains("delete"))
        .collect();
    assert_eq!(deletions, DELETE, "{}", run.text);
}

/// The input closes when a signal kills the xtask.
#[test]
fn qa_16_a_killed_xtask_deletes_the_worker_and_the_database() {
    let fake = Fake::new("input");
    fake.set("hang", "/tests/one");
    let run = fake.wait(fake.command(""), Some("tests"));
    examine_failed_run(&run);
}

#[test]
fn qa_16_a_failed_deletion_gives_a_warning_with_the_name() {
    let fake = Fake::new("warning");
    fake.set("fail", "d1 delete\n");
    let run = fake.run();
    let warning = format!("WARNING: not deleted: the D1 database: {}", run.name);
    assert!(run.text.contains(&warning), "{}", run.text);
    assert!(
        run.text
            .contains(&format!("wrangler d1 delete {}", run.name))
    );
    assert!(!run.success);
    assert!(!run.events.contains(&r#"{"end":true}"#.to_owned()));
    // The first deletion must not stop the second one, and a deletion gets more than one try.
    assert!(run.log.contains(&DELETE[0].to_owned()));
    let tries = run.log.iter().filter(|line| *line == DELETE[1]).count();
    assert_eq!(tries, 3);
    let fake = Fake::new("warning-worker");
    fake.set("fail", "delete\n");
    let run = fake.run();
    assert!(
        run.text.contains("WARNING: not deleted: the Worker"),
        "{}",
        run.text
    );
    assert_eq!(run.log.last().unwrap(), DELETE[1]);
}

#[test]
fn qa_16_a_url_that_never_answers_stops_the_run() {
    let fake = Fake::new("never");
    fake.set("never", "yes");
    let run = fake.run();
    assert_eq!(run.log, [&CREATE[..], &DELETE].concat(), "{}", run.text);
    examine_failed_run(&run);
}

/// The fake `wrangler` writes the account, the secret, an address and the host in its output.
#[test]
fn qa_16_no_output_and_no_argument_has_the_secret_or_the_account() {
    let fake = Fake::new("private");
    fake.set("fail", "deploy\n");
    let failed = fake.run();
    let secret = fake.read("secret");
    assert_eq!(secret.len(), 64);
    let fake = Fake::new("private-pass");
    let passed = fake.run();
    let second = fake.read("secret");
    assert_ne!(secret, second);
    for run in [&failed, &passed] {
        let all = format!(
            "{}{}{}",
            run.text,
            run.events.join("\n"),
            run.log.join("\n")
        );
        for private in [
            &secret,
            &second,
            ACCOUNT,
            "person@example.com",
            "private.workers",
        ] {
            assert!(!all.contains(private), "{private}\n{all}");
        }
    }
    let environment = fake.read("environment");
    assert!(!environment.contains(&second));
    assert!(!fake.read("config").contains(&second));
    assert!(!fake.read("config").contains(ACCOUNT));
}

/// A different environment or a different name can make wrangler change a Worker of the person.
/// When an agent runs it, wrangler can register a workers.dev subdomain with no question.
#[test]
fn qa_16_wrangler_sends_no_metrics_and_gets_no_different_worker_name() {
    let fake = Fake::new("environment");
    fake.run();
    let environment = fake.read("environment");
    assert!(environment.contains("WRANGLER_SEND_METRICS=false\n"));
    assert!(!environment.contains("CLOUDFLARE_ENV="));
    assert!(!environment.contains("WRANGLER_CI_OVERRIDE_NAME="));
    assert!(!environment.contains("CLAUDECODE="));
    // The sign-in of the person stays.
    assert!(environment.contains("CLOUDFLARE_API_TOKEN=the token of the person\n"));
    assert!(environment.contains("HOME="));
}

#[test]
fn qa_16_the_configuration_names_only_the_resources_of_the_run() {
    let fake = Fake::new("config");
    let run = fake.run();
    let config = fake.read("config").replace(&run.name, "NAME");
    let config: serde_json::Value = serde_json::from_str(&config).unwrap();
    let expected = serde_json::json!({
        "name": "NAME",
        "main": fake.0.join("build/index.js"),
        "compatibility_date": "2026-11-01",
        "workers_dev": true,
        "preview_urls": false,
        "send_metrics": false,
        "d1_databases": [{
            "binding": "DB",
            "database_name": "NAME",
            "database_id": "11111111-2222-4333-8444-555555555555",
        }],
        "durable_objects": {"bindings": [{"name": "OBJECT", "class_name": "TestObject"}]},
        "migrations": [{"tag": "v1", "new_sqlite_classes": ["TestObject"]}],
        "services": [{"binding": "SELF", "service": "NAME"}],
    });
    assert_eq!(config, expected);
}

#[test]
fn qa_16_a_remote_run_without_an_account_creates_nothing() {
    for account in ["", "incorrect"] {
        let fake = Fake::new("account");
        let mut command = fake.command("");
        command.env("CLOUDFLARE_ACCOUNT_ID", account);
        let run = fake.wait(command, None);
        assert_eq!(run.log, Vec::<String>::new());
        assert!(run.text.contains("CLOUDFLARE_ACCOUNT_ID"), "{}", run.text);
        assert!(!run.success);
    }
}

#[test]
fn qa_16_a_remote_run_leaves_no_file() {
    let fake = Fake::new("files");
    fake.run();
    let left = std::fs::read_dir(fake.0.join("tmp")).unwrap().count();
    assert_eq!(left, 0);
}
