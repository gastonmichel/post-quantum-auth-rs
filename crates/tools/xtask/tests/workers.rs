//! `cargo xtask test-workers` with fake tools (QA-16). No test starts the Workers runtime, and no
//! test uses the network.
#![allow(clippy::unwrap_used)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::{Command, Output};

/// A directory with the fake tools of one test.
struct Fake(PathBuf);

impl Fake {
    /// Makes a fake `worker-build`, and a fake wrangler package with this `miniflare`.
    fn new(name: &str, miniflare: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("pqauth-workers-test-{}-{name}", std::process::id()));
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::create_dir_all(root.join("tmp")).unwrap();
        let module = root.join("lib/node_modules/miniflare");
        std::fs::create_dir_all(&module).unwrap();
        std::fs::write(module.join("index.js"), miniflare).unwrap();
        let fake = Self(root);
        // The third argument is the directory of the build.
        let build = "mkdir -p \"$3\" && : > \"$3/index.js\" && : > \"$3/index_bg.wasm\"";
        fake.tool("worker-build", build);
        fake.tool("wrangler", "exit 1");
        fake
    }

    /// Makes a tool from the text of a shell script.
    fn tool(&self, name: &str, script: &str) {
        let path = self.0.join("bin").join(name);
        std::fs::write(&path, format!("#!/usr/bin/env bash\n{script}\n")).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    /// Runs `xtask test-workers` with the fake tools before the usual tools.
    fn run(&self) -> Output {
        self.run_with(&[])
    }

    fn run_with(&self, arguments: &[&str]) -> Output {
        let path = std::env::var("PATH").unwrap();
        let tool = self.0.join("bin/worker-build");
        Command::new(env!("CARGO_BIN_EXE_xtask"))
            .arg("test-workers")
            .args(arguments)
            .env("HOME", self.0.join("home"))
            .env("PATH", format!("{}:{path}", self.0.join("bin").display()))
            .env("TMPDIR", self.0.join("tmp"))
            .env("WASM_BINDGEN_BIN", &tool)
            .env("WASM_OPT_BIN", &tool)
            .env("ESBUILD_BIN", &tool)
            .output()
            .unwrap()
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// A `miniflare` with two tests that pass. `STOP` is the body of its function `dispose`.
const MINIFLARE: &str = r#"
exports.convertV4MiniflareOptions = (options) => options;
exports.Miniflare = class {
  async dispatchFetch(url) {
    const path = new URL(url).pathname;
    return { status: 200, text: async () => (path === "/tests" ? "a\nb" : JSON.stringify({ error: null, notes: [path] })) };
  }
  async dispose() { STOP }
};
"#;

#[test]
fn qa_16_a_run_with_a_result_for_each_test_passes() {
    let fake = Fake::new("pass", &MINIFLARE.replace("STOP", ""));
    let output = fake.run();
    assert!(
        text(&output).contains("note: /tests/a"),
        "{}",
        text(&output)
    );
    assert!(
        text(&output).contains("2 passed; 0 failed"),
        "{}",
        text(&output)
    );
    assert!(output.status.success(), "{}", text(&output));
}

#[test]
fn qa_16_a_runtime_that_does_not_stop_fails_the_command() {
    let stop = "throw new Error('the runtime did not stop');";
    let fake = Fake::new("stop", &MINIFLARE.replace("STOP", stop));
    let output = fake.run();
    assert!(
        text(&output).contains("the runtime did not stop"),
        "{}",
        text(&output)
    );
    assert!(!output.status.success(), "{}", text(&output));
}

#[test]
fn qa_16_a_runtime_that_ends_with_an_error_fails_the_command() {
    let fake = Fake::new("status", MINIFLARE);
    let events = r#"echo '{"tests": ["a"]}'
echo '{"test": "a", "error": null}'
echo '{"end": true}'
exit 3"#;
    fake.tool("node", events);
    let output = fake.run();
    assert!(
        text(&output).contains("1 passed; 0 failed"),
        "{}",
        text(&output)
    );
    assert!(!output.status.success(), "{}", text(&output));
}

/// `wrangler` finds the sign-in of the person in the home directory. Only the remote run uses it.
#[test]
fn qa_16_only_the_remote_run_uses_the_service_and_the_home_directory_of_the_person() {
    let fake = Fake::new("remote", MINIFLARE);
    let node = r#"echo "script $(basename "$1") filter $3 home $HOME"
echo '{"tests": ["a"]}'
echo '{"test": "a", "error": null}'
echo '{"end": true}'"#;
    fake.tool("node", node);
    let home = fake.0.join("home").display().to_string();
    let remote = fake.run_with(&["--remote", "some"]);
    let expected = format!("script remote.cjs filter some home {home}\n");
    assert!(text(&remote).contains(&expected), "{}", text(&remote));
    assert!(remote.status.success(), "{}", text(&remote));
    let remote = fake.run_with(&["--remote"]);
    let expected = format!("script remote.cjs filter  home {home}\n");
    assert!(text(&remote).contains(&expected), "{}", text(&remote));
    let local = fake.run_with(&["some"]);
    assert!(
        text(&local).contains("script run.cjs filter some"),
        "{}",
        text(&local)
    );
    assert!(!text(&local).contains(&home), "{}", text(&local));
}
