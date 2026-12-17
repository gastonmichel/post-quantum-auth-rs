//! The command `cargo xtask conformance` (QA-5, QA-16).
//!
//! Use: `scripts/dev.sh -s conformance cargo xtask conformance [--output <directory>]`
//!
//! The command starts MongoDB, the conformance suite, an HTTPS proxy and the test provider
//! application on `127.0.0.1`. It runs the basic test plan, and compares the results with
//! `tests/conformance/expected.json`. With `--output`, it writes the results and the logs into a
//! new directory, with no secret in them.

use serde_json::{Value, json};
use std::ffi::OsString;
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, TcpListener};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};
use xtask::conformance::{self, Deviation, ModuleRun, PlanInput, Ports, Problem};
use xtask::postgres::path_is_safe;
use xtask::workers::Running;

/// The committed list of the expected deviations, relative to the workspace root.
const EXPECTED: &str = "tests/conformance/expected.json";

/// The variable that names the JAR file of the suite. The shell `conformance` of the flake sets it.
const SUITE: &str = "PQAUTH_CONFORMANCE_SUITE";

/// The time that the servers have for their start.
const START: Duration = Duration::from_mins(5);

/// The time of one module. The longest module waits for 30 seconds before its last request.
const MODULE: Duration = Duration::from_mins(4);

/// The time that the servers have for their stop. The supervisor itself waits for 10 seconds.
const GRACE: Duration = Duration::from_secs(30);

/// The address of the test user.
const EMAIL: &str = "user@example.com";

/// Runs the command if the arguments name it. Gives `None` for other commands.
pub(crate) fn dispatch() -> Option<ExitCode> {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let output = match args.as_slice() {
        [command] if command == "conformance" => None,
        [command, option, directory] if command == "conformance" && option == "--output" => {
            Some(PathBuf::from(directory))
        }
        _ => return None,
    };
    Some(match run(output.as_deref()) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("xtask conformance: {error}");
            ExitCode::FAILURE
        }
    })
}

/// Gives the text of an error. `map_err` gives the error as a value.
#[allow(clippy::needless_pass_by_value)]
fn text(error: impl ToString) -> String {
    error.to_string()
}

/// Deletes the directory of the run, if the supervisor did not delete it.
struct RunDirectory(PathBuf);

impl Drop for RunDirectory {
    fn drop(&mut self) {
        if self.0.exists()
            && let Err(error) = std::fs::remove_dir_all(&self.0)
        {
            let path = self.0.display();
            eprintln!("xtask conformance: cannot delete {path}: {error}");
        }
    }
}

/// The servers of one run. A drop stops the servers first, and then deletes the directory.
struct Servers {
    running: Running,
    run: RunDirectory,
    ports: Ports,
    /// The values that must not be in an output.
    secrets: Vec<String>,
}

/// Runs the plan. Gives `true` if the results and the list are the same.
fn run(output: Option<&Path>) -> Result<bool, String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let expected = std::fs::read_to_string(root.join(EXPECTED)).map_err(text)?;
    let expected = conformance::parse_expected(&expected)
        .map_err(|error| format!("{EXPECTED} is not correct: {error}"))?;
    let suite = std::env::var(SUITE).map_err(|_| {
        format!("{SUITE} is not set. Run the command in the shell conformance of the flake.")
    })?;
    if let Some(output) = output {
        std::fs::create_dir_all(output).map_err(text)?;
    }
    let provider = build_provider(&root)?;
    let start = Instant::now();
    let mut servers = Servers::start(&suite, &provider)?;
    let mut runs = Vec::new();
    let result = servers.run_plan(output, &mut runs);
    let logs = output.map_or(Ok(()), |output| servers.write_logs(output));
    let stopped = servers.running.stop();
    let plan = result?;
    logs?;
    stopped?;
    let problems = conformance::compare(&plan, &runs, &expected);
    print_results(&runs, &problems);
    if let Some(output) = output {
        let report = report(&runs, &problems);
        std::fs::write(output.join("report.json"), report).map_err(text)?;
    }
    let (count, seconds) = (runs.len(), start.elapsed().as_secs());
    let result = if problems.is_empty() { "ok" } else { "FAILED" };
    eprintln!("\nconformance result: {result}. {count} modules in {seconds} seconds");
    Ok(problems.is_empty())
}

/// Builds the test provider application, and gives the path of its binary.
fn build_provider(root: &Path) -> Result<String, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .args([
            "build",
            "--locked",
            "--message-format=json-render-diagnostics",
        ])
        .args(["-p", "pqauth-conformance-provider", "--manifest-path"])
        .arg(root.join("Cargo.toml"))
        .stderr(Stdio::inherit())
        .output()
        .map_err(|error| format!("cargo did not start: {error}"))?;
    if !output.status.success() {
        return Err("the build of the test provider application failed".to_owned());
    }
    let lines = String::from_utf8_lossy(&output.stdout);
    let mut messages = lines
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok());
    messages
        .find_map(|message| message.get("executable")?.as_str().map(str::to_owned))
        .ok_or_else(|| "cargo named no binary".to_owned())
}

/// Finds free ports. All the listeners exist at the same time, thus the ports are different.
fn free_ports() -> std::io::Result<Ports> {
    let listen = || TcpListener::bind((Ipv4Addr::LOCALHOST, 0));
    let listeners = [listen()?, listen()?, listen()?, listen()?, listen()?];
    let port = |listener: &TcpListener| Ok::<_, std::io::Error>(listener.local_addr()?.port());
    let [database, suite, provider, suite_proxy, provider_proxy] = &listeners;
    Ok(Ports {
        database: port(database)?,
        suite: port(suite)?,
        provider: port(provider)?,
        suite_proxy: port(suite_proxy)?,
        provider_proxy: port(provider_proxy)?,
    })
}

/// Makes a password for the test user.
fn password() -> std::io::Result<String> {
    let mut bytes = [0_u8; 16];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(format!("{:032x}", u128::from_be_bytes(bytes)))
}

/// Writes a new file that only the current user can read.
fn write_private(path: &Path, content: &str) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    options.open(path)?.write_all(content.as_bytes())
}

impl Servers {
    /// Makes the directory of the run, and starts each server.
    fn start(suite: &str, provider: &str) -> Result<Self, String> {
        let run = std::env::temp_dir().join(format!("pqauth-conformance-{}", std::process::id()));
        if !path_is_safe(&run) || !path_is_safe(Path::new(provider)) {
            return Err(format!("the path {} is not safe", run.display()));
        }
        let mut directory = std::fs::DirBuilder::new();
        directory.mode(0o700);
        directory.create(&run).map_err(text)?;
        let run = RunDirectory(run);
        // The supervisor starts first. Thus it deletes the directory also after an early signal.
        let mut command = Command::new("bash");
        command
            .args(["-c", conformance::SUPERVISOR, "supervisor"])
            .arg(&run.0);
        let running = Running::start(&mut command, GRACE)
            .map_err(|error| format!("bash did not start: {error}"))?;
        let ports = free_ports().map_err(text)?;
        let mut servers = Self {
            running,
            run,
            ports,
            secrets: Vec::new(),
        };
        servers.write_files(suite, provider)?;
        Ok(servers)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.run.0.join(name)
    }

    fn suite_origin(&self) -> String {
        format!("https://localhost:{}", self.ports.suite_proxy)
    }

    fn provider_origin(&self) -> String {
        format!("https://localhost:{}", self.ports.provider_proxy)
    }

    /// Writes each file of the run. The last file starts the servers.
    fn write_files(&mut self, suite: &str, provider: &str) -> Result<(), String> {
        for name in ["start", "log", "mongodb", "home", "tmp"] {
            std::fs::create_dir(self.path(name)).map_err(text)?;
        }
        let certificate = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
            ])
            .args(["-nodes", "-days", "2", "-subj", "/CN=localhost"])
            .args(["-addext", "subjectAltName=DNS:localhost", "-keyout"])
            .arg(self.path("key.pem"))
            .arg("-out")
            .arg(self.path("certificate.pem"))
            .output()
            .map_err(|error| format!("openssl did not start: {error}"))?;
        if !certificate.status.success() {
            let error = String::from_utf8_lossy(&certificate.stderr);
            return Err(format!("openssl made no certificate: {error}"));
        }
        let password = password().map_err(text)?;
        self.secrets.push(password.clone());
        let settings = json!({
            "port": self.ports.provider,
            "base_url": self.provider_origin(),
            "callback": conformance::callback(&self.suite_origin()),
            "email": EMAIL,
            "password": password,
            "database": self.path("provider.sqlite"),
            "clients": self.path("clients.json"),
        });
        write_private(&self.path("provider.json"), &settings.to_string()).map_err(text)?;
        let run = self.run.0.to_string_lossy();
        let proxy = conformance::proxy_config(&run, self.ports);
        write_private(&self.path("nginx.conf"), &proxy).map_err(text)?;
        for (name, script) in conformance::start_scripts(&run, suite, provider, self.ports) {
            write_private(&self.path("start").join(name), &script).map_err(text)?;
        }
        write_private(&self.path("ready"), "").map_err(text)
    }

    /// Waits until `ready` gives a value. Stops if a server ended.
    fn wait<T>(
        &self,
        limit: Duration,
        step: &str,
        mut ready: impl FnMut() -> Result<Option<T>, String>,
    ) -> Result<T, String> {
        let end = Instant::now() + limit;
        loop {
            if let Some(value) = ready()? {
                return Ok(value);
            }
            if let Some(name) = self.running.line(Duration::from_millis(250)) {
                let log = self.path("log").join(format!("{name}.log"));
                let log = std::fs::read_to_string(log).unwrap_or_default();
                let last: Vec<&str> = log.lines().rev().take(20).collect();
                let last: Vec<&str> = last.into_iter().rev().collect();
                let last = conformance::redact(&last.join("\n"), &self.secrets);
                return Err(format!("the server {name} ended {step}:\n{last}"));
            }
            if Instant::now() > end {
                return Err(format!("the time limit ended {step}"));
            }
        }
    }

    /// Calls the API of the suite. Gives the status, and the body as JSON.
    fn call(
        &self,
        method: &str,
        path: &str,
        query: &[(&str, &str)],
        body: Option<&Value>,
    ) -> Result<(u16, Value), String> {
        let mut command = Command::new("curl");
        command
            .args([
                "--silent",
                "--show-error",
                "--noproxy",
                "*",
                "--max-time",
                "60",
            ])
            .args([
                "--request",
                method,
                "--write-out",
                "\n%{http_code}",
                "--cacert",
            ])
            .arg(self.path("certificate.pem"))
            .args(["--header", "Accept: application/json"]);
        for (name, value) in query {
            command.args(["--url-query", &format!("{name}={value}")]);
        }
        if body.is_some() {
            // The body has secrets. Thus it does not go into the arguments of the process.
            command.args([
                "--header",
                "Content-Type: application/json",
                "--data-binary",
                "@-",
            ]);
        }
        let mut child = command
            .arg(format!("{}/api/{path}", self.suite_origin()))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| format!("curl did not start: {error}"))?;
        if let (Some(mut input), Some(body)) = (child.stdin.take(), body) {
            input.write_all(body.to_string().as_bytes()).map_err(text)?;
        }
        let output = child.wait_with_output().map_err(text)?;
        if !output.status.success() {
            let error = String::from_utf8_lossy(&output.stderr);
            return Err(format!("{method} {path}: {}", error.trim()));
        }
        let answer = String::from_utf8_lossy(&output.stdout);
        let (body, status) = answer.rsplit_once('\n').unwrap_or_default();
        let status = status.parse().map_err(text)?;
        Ok((status, serde_json::from_str(body).unwrap_or_default()))
    }

    /// Calls the API, and gives the body of a successful answer.
    fn get(&self, path: &str) -> Result<Value, String> {
        match self.call("GET", path, &[], None)? {
            (200, body) => Ok(body),
            (status, _) => Err(format!("GET {path}: status {status}")),
        }
    }

    /// Creates the plan and runs its modules. Gives the names of the modules of the plan.
    fn run_plan(
        &mut self,
        output: Option<&Path>,
        runs: &mut Vec<ModuleRun>,
    ) -> Result<Vec<String>, String> {
        eprintln!("xtask conformance: the servers start");
        let clients = self.path("clients.json");
        let clients = self.wait(START, "before the provider was ready", || {
            Ok(std::fs::read_to_string(&clients).ok())
        })?;
        let clients: Value = serde_json::from_str(&clients).map_err(text)?;
        let secrets = clients
            .as_object()
            .into_iter()
            .flat_map(|clients| clients.values());
        let secrets = secrets.filter_map(|client| client.get("client_secret")?.as_str());
        self.secrets.extend(secrets.map(str::to_owned));
        self.wait(START, "before the suite was ready", || {
            let answer = self.call("GET", "plan", &[("length", "1")], None);
            Ok(answer.ok().filter(|answer| answer.0 == 200))
        })?;
        let config = conformance::plan_config(&PlanInput {
            suite: &self.suite_origin(),
            provider: &self.provider_origin(),
            email: EMAIL,
            password: self.secrets.first().map_or("", String::as_str),
            clients: &clients,
        });
        let query = [
            ("planName", conformance::PLAN),
            ("variant", conformance::VARIANT),
        ];
        let (status, plan) = self.call("POST", "plan", &query, Some(&config))?;
        let modules = plan.get("modules").and_then(Value::as_array);
        let (Some(id), Some(modules)) = (plan.get("id").and_then(Value::as_str), modules) else {
            return Err(format!(
                "the suite did not create the plan: status {status}"
            ));
        };
        let mut names = Vec::new();
        for module in modules {
            let name = module.get("testModule").and_then(Value::as_str);
            let name = name.ok_or("a module of the plan has no name")?.to_owned();
            let variant = module.get("variant").cloned().unwrap_or_else(|| json!({}));
            let start = Instant::now();
            let run = self.run_module(id, &name, &variant, output)?;
            let seconds = start.elapsed().as_secs();
            eprintln!(
                "module {name} ... {} {} ({seconds} s)",
                run.status, run.result
            );
            runs.push(run);
            names.push(name);
        }
        Ok(names)
    }

    /// Runs one module until it has a final status, or until the time limit.
    fn run_module(
        &self,
        plan: &str,
        name: &str,
        variant: &Value,
        output: Option<&Path>,
    ) -> Result<ModuleRun, String> {
        let variant = variant.to_string();
        let query = [("test", name), ("plan", plan), ("variant", &variant)];
        let (status, created) = self.call("POST", "runner", &query, None)?;
        let id = created.get("id").and_then(Value::as_str);
        let id = id.ok_or_else(|| format!("{name}: the suite gave the status {status}"))?;
        let path = format!("info/{id}");
        let end = Instant::now() + MODULE;
        let info = self.wait(MODULE * 2, &format!("in {name}"), || {
            let info = self.get(&path)?;
            let status = info.get("status").and_then(Value::as_str);
            let last = matches!(status, Some("FINISHED" | "INTERRUPTED"));
            // After the time limit, the comparison reports the module. The next module uses the
            // same alias, thus the suite stops a module that still waits.
            Ok((last || Instant::now() > end).then_some(info))
        })?;
        let log = self.get(&format!("log/{id}"))?;
        // The results come from the public log. Thus no output can have a secret.
        let log = conformance::public_log(&log, &self.secrets);
        if let Some(output) = output {
            std::fs::write(output.join(format!("{name}.json")), format!("{log:#}"))
                .map_err(text)?;
        }
        conformance::module_run(name, &info, &log)
    }

    /// Copies the log of each server, with no secret.
    fn write_logs(&self, output: &Path) -> Result<(), String> {
        for file in std::fs::read_dir(self.path("log")).map_err(text)? {
            let file = file.map_err(text)?;
            let log = std::fs::read(file.path()).map_err(text)?;
            let log = conformance::redact(&String::from_utf8_lossy(&log), &self.secrets);
            std::fs::write(output.join(file.file_name()), log).map_err(text)?;
        }
        Ok(())
    }
}

/// Gives the text and the items of a deviation.
fn cause(deviation: &Deviation) -> String {
    let Deviation { detail, items, .. } = deviation;
    if items.is_empty() {
        detail.clone()
    } else {
        format!("{detail} [{}]", items.join(", "))
    }
}

/// Prints each deviation and each problem.
fn print_results(runs: &[ModuleRun], problems: &[Problem]) {
    for deviation in runs.iter().flat_map(|run| &run.deviations) {
        let not_expected = Problem::NotExpected(deviation.clone());
        let expected = if problems.contains(&not_expected) {
            "NOT EXPECTED"
        } else {
            "expected"
        };
        let block = if deviation.block.is_empty() {
            String::new()
        } else {
            format!(" in \"{}\"", deviation.block)
        };
        let (module, condition) = (&deviation.module, &deviation.condition);
        eprintln!(
            "{expected}: {module}: {condition} {}{block}: {}",
            deviation.result,
            cause(deviation)
        );
    }
    for problem in problems {
        match problem {
            Problem::NotRun(module) => eprintln!("did not run: {module}"),
            Problem::NotPlanned(module) => eprintln!("is not in the plan: {module}"),
            Problem::NotFinal(module, status) => {
                eprintln!("no final result: {module} has the status {status}");
            }
            Problem::Repeated(module) => eprintln!("occurs more than one time: {module}"),
            Problem::NotAgreed(module, result) => {
                eprintln!("the log does not agree with the result: {module} has {result}");
            }
            Problem::DidNotOccur(deviation) => eprintln!(
                "an entry of {EXPECTED} did not occur: {}: {} {} \"{}\": {}",
                deviation.module,
                deviation.condition,
                deviation.result,
                deviation.block,
                cause(deviation)
            ),
            Problem::NotExpected(_) => {}
        }
    }
}

/// Gives the results as JSON. An entry of `not_expected` has the form of the committed list.
fn report(runs: &[ModuleRun], problems: &[Problem]) -> String {
    let value = |deviation: &Deviation| {
        json!({
            "module": deviation.module,
            "block": deviation.block,
            "condition": deviation.condition,
            "result": deviation.result,
            "detail": deviation.detail,
            "items": deviation.items,
        })
    };
    let modules = runs
        .iter()
        .map(|run| json!({"module": run.module, "status": run.status, "result": run.result}));
    let deviations = runs.iter().flat_map(|run| &run.deviations).map(value);
    let not_expected = problems.iter().filter_map(|problem| match problem {
        Problem::NotExpected(deviation) => Some(value(deviation)),
        _ => None,
    });
    let report = json!({
        "modules": modules.collect::<Vec<_>>(),
        "deviations": deviations.collect::<Vec<_>>(),
        "not_expected": not_expected.collect::<Vec<_>>(),
    });
    format!("{report:#}\n")
}
