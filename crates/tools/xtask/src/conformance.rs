//! The decisions of `cargo xtask conformance` (QA-5, QA-16): the configuration of the test plan,
//! the comparison of the results with the committed list, and the redaction of the log.
//!
//! The functions here do no input and no output. `conformance_command.rs` has the processes.

use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// The name of the test plan (QA-5).
pub const PLAN: &str = "oidcc-basic-certification-test-plan";

/// The name of the plan in the paths of the suite.
pub const ALIAS: &str = "pqauth";

/// The variant of the plan: the suite reads the metadata of the provider, and the provider has
/// its clients before the run.
pub const VARIANT: &str =
    r#"{"server_metadata":"discovery","client_registration":"static_client"}"#;

/// The name of the condition for a result of the module itself, for example of a skipped module.
/// It is also the condition if the log of a module has no entry that gives the cause.
pub const MODULE: &str = "(module)";

/// One deviation of a module from a full pass.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Deviation {
    /// The name of the test module.
    pub module: String,
    /// The name of the block in the log of the module. It is empty outside the blocks.
    pub block: String,
    /// The condition that gave the result, or [`MODULE`].
    pub condition: String,
    /// The result: `FAILURE`, `WARNING`, `REVIEW` or `SKIPPED`.
    pub result: String,
    /// The cause. A module run has the full text of the log entry here. The committed list has a
    /// part of that text, which is the same in each run.
    pub detail: String,
    /// Each item that the log entry names, in alphabetical sequence. Examples: the absent claims,
    /// the algorithm of a token.
    pub items: Vec<String>,
}

/// One entry of the committed list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expected {
    /// The deviation that must occur.
    pub deviation: Deviation,
    /// The decision record that explains it.
    pub record: String,
    /// The reason.
    pub reason: String,
}

/// The result of one module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleRun {
    /// The name of the test module.
    pub module: String,
    /// The last status, for example `FINISHED`.
    pub status: String,
    /// The last result, for example `PASSED`. It is empty if the suite gave no result.
    pub result: String,
    /// The deviations in the log of the module, in the sequence of the log.
    pub deviations: Vec<Deviation>,
}

/// A cause for the failure of the job.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Problem {
    /// A module of the plan did not run.
    NotRun(String),
    /// A module ran, but the plan does not have it.
    NotPlanned(String),
    /// The plan or the results have this module more than one time.
    Repeated(String),
    /// A module has no final result. The text is the last status.
    NotFinal(String, String),
    /// The result of a module does not agree with its log. The text is the result.
    NotAgreed(String, String),
    /// The list has no entry for this deviation.
    NotExpected(Deviation),
    /// This entry of the list did not occur.
    DidNotOccur(Deviation),
}

/// Reads the committed list.
///
/// # Errors
///
/// The text names the entry that is not correct: a field is absent or empty, the record has no
/// correct identifier, or two entries are the same.
pub fn parse_expected(text: &str) -> Result<Vec<Expected>, String> {
    let file: Value = serde_json::from_str(text).map_err(|error| error.to_string())?;
    let entries = file.as_array().ok_or("the list is not an array")?;
    let mut expected: Vec<Expected> = Vec::new();
    for value in entries {
        let incorrect = |field: &str| format!("the field {field} is not correct in {value}");
        let field = |name: &str| value.get(name).and_then(Value::as_str);
        let full = |name: &str| {
            field(name)
                .filter(|text| !text.trim().is_empty())
                .map(str::to_owned)
                .ok_or_else(|| incorrect(name))
        };
        let entry = Expected {
            deviation: Deviation {
                module: full("module")?,
                block: field("block").ok_or_else(|| incorrect("block"))?.into(),
                condition: full("condition")?,
                result: full("result")?,
                detail: full("detail")?,
                items: expected_items(value).ok_or_else(|| incorrect("items"))?,
            },
            record: full("record")?,
            reason: full("reason")?,
        };
        if !is_deviation(&entry.deviation.result) {
            return Err(incorrect("result"));
        }
        if !is_record(&entry.record) {
            return Err(incorrect("record"));
        }
        if expected
            .iter()
            .any(|other| is_same_place(&other.deviation, &entry.deviation))
        {
            return Err(format!("the list has two entries for {value}"));
        }
        expected.push(entry);
    }
    Ok(expected)
}

/// Gives the items of an entry of the list in alphabetical sequence. The answer is `None` if the
/// field is absent, or if an item is not a text or is empty.
fn expected_items(value: &Value) -> Option<Vec<String>> {
    let items = value.get("items")?.as_array()?.iter();
    let mut items: Vec<String> = items
        .map(|item| Some(item.as_str().filter(|item| !item.is_empty())?.to_owned()))
        .collect::<Option<_>>()?;
    items.sort();
    Some(items)
}

/// Gives `true` if the two deviations have the same module, block, condition and result.
fn is_same_place(one: &Deviation, other: &Deviation) -> bool {
    one.module == other.module
        && one.block == other.block
        && one.condition == other.condition
        && one.result == other.result
}

/// Gives `true` if the entry of the list permits the deviation. The text of the log contains the
/// detail of the entry, and the items are exactly the same.
fn permits(entry: &Deviation, deviation: &Deviation) -> bool {
    is_same_place(entry, deviation)
        && deviation.detail.contains(&entry.detail)
        && entry.items == deviation.items
}

/// The fields of a log entry that name items: the absent claims, the problems of the keys, the
/// algorithm of a token, and the text that the browser found on a page.
const ITEM_FIELDS: [&str; 4] = ["missing_items", "issues", "alg", "matched_regexp"];

/// Gives each item that the log entry names, in alphabetical sequence, because the suite gives
/// the claims in a random sequence. A problem of a key has its text in the field `detail`.
fn items_of(entry: &Value) -> Vec<String> {
    let mut items = Vec::new();
    for value in ITEM_FIELDS.iter().filter_map(|&name| entry.get(name)) {
        let one = std::slice::from_ref(value);
        for item in value.as_array().map_or(one, Vec::as_slice) {
            let text = item.get("detail").unwrap_or(item);
            items.push(
                text.as_str()
                    .map_or_else(|| text.to_string(), str::to_owned),
            );
        }
    }
    items.sort();
    items
}

/// Gives `true` for a result that is not a pass.
fn is_deviation(result: &str) -> bool {
    matches!(result, "FAILURE" | "WARNING" | "REVIEW" | "SKIPPED")
}

/// Gives `true` for the identifier of a decision record, for example `OAP-3`.
fn is_record(text: &str) -> bool {
    text.split_once('-').is_some_and(|(area, number)| {
        (2..=3).contains(&area.len())
            && area.bytes().all(|byte| byte.is_ascii_uppercase())
            && number.parse::<u32>().is_ok()
    })
}

/// Gives the result of one module from its information and its log. The two values are the
/// answers of the API of the suite.
///
/// # Errors
///
/// The log is not an array.
pub fn module_run(module: &str, info: &Value, log: &Value) -> Result<ModuleRun, String> {
    let text = |value: &Value, name: &str| {
        let text = value.get(name).and_then(Value::as_str);
        text.unwrap_or_default().to_owned()
    };
    let log = log.as_array().ok_or("the log is not an array")?;
    let mut blocks = BTreeMap::new();
    let mut deviations = Vec::new();
    for entry in log {
        let block = text(entry, "blockId");
        if entry.get("startBlock").and_then(Value::as_bool) == Some(true) {
            blocks.insert(block, text(entry, "msg"));
            continue;
        }
        let result = text(entry, "result");
        // The suite asks for an image before it knows the answer of the provider. If the provider
        // gave a correct error, the suite sets this field, and the request has no effect.
        if entry
            .get("image_no_longer_required")
            .and_then(Value::as_bool)
            == Some(true)
        {
            continue;
        }
        if is_deviation(&result) {
            // A result of the module itself has the name of the module as its source.
            let source = text(entry, "src");
            deviations.push(Deviation {
                module: module.to_owned(),
                block: blocks.get(&block).cloned().unwrap_or_default(),
                condition: if source == module {
                    MODULE.to_owned()
                } else {
                    source
                },
                result,
                detail: text(entry, "msg"),
                items: items_of(entry),
            });
        }
    }
    let result = text(info, "result");
    if deviations.is_empty() && is_deviation(&result) {
        deviations.push(Deviation {
            module: module.to_owned(),
            block: String::new(),
            condition: MODULE.to_owned(),
            result: result.clone(),
            detail: String::new(),
            items: Vec::new(),
        });
    }
    Ok(ModuleRun {
        module: module.to_owned(),
        status: text(info, "status"),
        result,
        deviations,
    })
}

/// Compares the results of the modules with the plan and the committed list. The job passes
/// only if the answer is empty.
#[must_use]
pub fn compare(plan: &[String], runs: &[ModuleRun], expected: &[Expected]) -> Vec<Problem> {
    let mut problems = Vec::new();
    if plan.is_empty() {
        problems.push(Problem::NotRun(PLAN.to_owned()));
    }
    let ran_modules = runs.iter().map(|run| &run.module);
    for module in plan.iter().chain(ran_modules).collect::<BTreeSet<_>>() {
        let planned = plan.iter().filter(|name| *name == module).count();
        let ran = runs.iter().filter(|run| run.module == *module).count();
        if ran == 0 {
            problems.push(Problem::NotRun(module.clone()));
        }
        if planned == 0 {
            problems.push(Problem::NotPlanned(module.clone()));
        }
        if planned > 1 || ran > 1 {
            problems.push(Problem::Repeated(module.clone()));
        }
    }
    for run in runs {
        if !is_final(run) {
            let (module, status) = (run.module.clone(), run.status.clone());
            problems.push(Problem::NotFinal(module, status));
        } else if run.result != result_of(&run.deviations) {
            let (module, result) = (run.module.clone(), run.result.clone());
            problems.push(Problem::NotAgreed(module, result));
        }
    }
    // One entry of the list permits one deviation. Thus a second deviation is not expected.
    let mut open: Vec<&Deviation> = expected.iter().map(|entry| &entry.deviation).collect();
    for deviation in runs.iter().flat_map(|run| &run.deviations) {
        if let Some(index) = open.iter().position(|entry| permits(entry, deviation)) {
            open.remove(index);
        } else {
            problems.push(Problem::NotExpected(deviation.clone()));
        }
    }
    let absent = open.into_iter().cloned();
    problems.extend(absent.map(Problem::DidNotOccur));
    problems
}

/// Gives `true` if the suite completed the module. Only `FINISHED` shows this: the suite
/// interrupts a module that cannot continue, and then the other checks of the module did not run.
fn is_final(run: &ModuleRun) -> bool {
    let complete = matches!(
        run.result.as_str(),
        "PASSED" | "FAILED" | "WARNING" | "REVIEW" | "SKIPPED"
    );
    run.status == "FINISHED" && complete
}

/// Gives the result that the suite must give to a module with these deviations. The sequence is
/// the sequence of `AbstractTestModule` in the suite: each result replaces the results below it.
fn result_of(deviations: &[Deviation]) -> &'static str {
    [
        ("FAILURE", "FAILED"),
        ("SKIPPED", "SKIPPED"),
        ("REVIEW", "REVIEW"),
        ("WARNING", "WARNING"),
    ]
    .into_iter()
    .find(|(result, _)| deviations.iter().any(|other| other.result == *result))
    .map_or("PASSED", |(_, result)| result)
}

/// The text in the place of a secret.
const REMOVED: &str = "[removed]";

/// A text of this length with a digit can be random.
const RANDOM_LENGTH: usize = 32;

/// Replaces each secret in `text`. A secret is one of `secrets`, a token with a prefix of pqauth,
/// a part of a JWT, or a long random text.
#[must_use]
pub fn redact(text: &str, secrets: &[String]) -> String {
    let mut clean = text.to_owned();
    for secret in secrets.iter().filter(|secret| !secret.is_empty()) {
        clean = clean.replace(secret.as_str(), REMOVED);
    }
    let in_word = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    let mut result = String::with_capacity(clean.len());
    let mut rest = clean.as_str();
    while let Some(first) = rest.chars().next() {
        let length = if in_word(first) {
            rest.find(|c| !in_word(c)).unwrap_or(rest.len())
        } else {
            rest.find(in_word).unwrap_or(rest.len())
        };
        let (word, after) = rest.split_at(length);
        result.push_str(if in_word(first) && is_secret(word) {
            REMOVED
        } else {
            word
        });
        rest = after;
    }
    result
}

/// Gives `true` for a token of pqauth, a part of a JWT, or a long text with a digit.
fn is_secret(word: &str) -> bool {
    let prefix = word.split_once('_').is_some_and(|(prefix, _)| {
        prefix.len() == 3 && prefix.starts_with("pq") && prefix.is_ascii()
    });
    let random = word.len() >= RANDOM_LENGTH && word.bytes().any(|byte| byte.is_ascii_digit());
    prefix || random || word.starts_with("eyJ")
}

/// Replaces each secret in each text of `value`, also in the nested values and their names.
fn redact_value(value: &Value, secrets: &[String]) -> Value {
    match value {
        Value::String(text) => Value::String(redact(text, secrets)),
        Value::Array(values) => values
            .iter()
            .map(|value| redact_value(value, secrets))
            .collect(),
        Value::Object(fields) => fields
            .iter()
            .map(|(name, value)| (redact(name, secrets), redact_value(value, secrets)))
            .collect(),
        Value::Null | Value::Bool(_) | Value::Number(_) => value.clone(),
    }
}

/// The fields of the log that go to the artifact.
const PUBLIC_FIELDS: [&str; 14] = [
    "time",
    "src",
    "msg",
    "result",
    "blockId",
    "startBlock",
    "requirements",
    "http",
    "response_status_code",
    "image_no_longer_required",
    "missing_items",
    "issues",
    "alg",
    "matched_regexp",
];

/// Gives the part of the log that goes to the artifact: only the named fields, with no secret.
#[must_use]
pub fn public_log(log: &Value, secrets: &[String]) -> Value {
    let entries = log.as_array().map_or(&[][..], Vec::as_slice);
    let entries = entries.iter().map(|entry| {
        let fields = PUBLIC_FIELDS
            .iter()
            .filter_map(|&name| Some((name.to_owned(), redact_value(entry.get(name)?, secrets))));
        Value::Object(fields.collect())
    });
    Value::Array(entries.collect())
}

/// The script that starts and stops the servers of a run. `bash -c` gets its text.
pub const SUPERVISOR: &str = include_str!("conformance-supervisor.sh");

/// The ports of one run, all on `127.0.0.1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ports {
    /// MongoDB.
    pub database: u16,
    /// The suite, with HTTP.
    pub suite: u16,
    /// The provider application, with HTTP.
    pub provider: u16,
    /// The HTTPS proxy of the suite.
    pub suite_proxy: u16,
    /// The HTTPS proxy of the provider application.
    pub provider_proxy: u16,
}

/// Gives the name and the text of the start script of each server. `run` is the directory of
/// the run, `suite` is the JAR file, and `provider` is the binary of the provider application.
#[must_use]
pub fn start_scripts(
    run: &str,
    suite: &str,
    provider: &str,
    ports: Ports,
) -> [(&'static str, String); 4] {
    let Ports {
        database,
        suite: port,
        suite_proxy,
        ..
    } = ports;
    let database_script = format!(
        "exec mongod --dbpath '{run}/mongodb' --bind_ip 127.0.0.1 --port {database} --nounixsocket"
    );
    // The profile `dev` signs in a local user, thus the suite needs no identity provider.
    let suite_script = format!(
        "export HOME='{run}/home'
cd '{run}/home'
exec java -Xmx1g -Duser.home='{run}/home' -Djava.io.tmpdir='{run}/tmp' -jar '{suite}' \\
  --spring.profiles.active=dev \\
  --server.address=127.0.0.1 \\
  --server.port={port} \\
  --spring.mongodb.uri=mongodb://127.0.0.1:{database}/test_suite \\
  --openid.mongodb.targetFeatureCompatibilityVersion= \\
  --fintechlabs.base_url=https://localhost:{suite_proxy} \\
  --fintechlabs.base_mtls_url=https://localhost:{suite_proxy} \\
  --spring.devtools.livereload.enabled=false
"
    );
    [
        ("mongodb", database_script),
        ("suite", suite_script),
        (
            "provider",
            format!("exec '{provider}' '{run}/provider.json'"),
        ),
        (
            "proxy",
            format!("exec nginx -p '{run}' -e '{run}/log/proxy.log' -c '{run}/nginx.conf'"),
        ),
    ]
}

/// Gives the configuration of the HTTPS proxy.
#[must_use]
pub fn proxy_config(run: &str, ports: Ports) -> String {
    let server = |listen: u16, port: u16| {
        format!(
            "  server {{
    listen 127.0.0.1:{listen} ssl;
    server_name localhost;
    location / {{
      proxy_pass http://127.0.0.1:{port};
      proxy_set_header Host $http_host;
      proxy_set_header X-Forwarded-For $remote_addr;
      proxy_set_header X-Forwarded-Proto https;
      proxy_set_header X-Forwarded-Host $host;
      proxy_set_header X-Forwarded-Port {listen};
      proxy_set_header X-Forwarded-Uri $request_uri;
    }}
  }}
"
        )
    };
    let suite = server(ports.suite_proxy, ports.suite);
    let provider = server(ports.provider_proxy, ports.provider);
    format!(
        "daemon off;
master_process off;
user root root;
pid '{run}/nginx.pid';
events {{ worker_connections 256; }}
http {{
  access_log off;
  client_body_temp_path '{run}/tmp/body';
  proxy_temp_path '{run}/tmp/proxy';
  fastcgi_temp_path '{run}/tmp/fastcgi';
  uwsgi_temp_path '{run}/tmp/uwsgi';
  scgi_temp_path '{run}/tmp/scgi';
  ssl_certificate '{run}/certificate.pem';
  ssl_certificate_key '{run}/key.pem';
  ssl_protocols TLSv1.2 TLSv1.3;
  client_max_body_size 8m;
  large_client_header_buffers 4 64k;
  proxy_buffer_size 64k;
  proxy_buffers 8 64k;
  proxy_busy_buffers_size 128k;
  proxy_read_timeout 120s;
{suite}{provider}}}
"
    )
}

/// The values for the configuration of the plan.
#[derive(Clone)]
pub struct PlanInput<'a> {
    /// The HTTPS origin of the suite.
    pub suite: &'a str,
    /// The HTTPS origin of the provider.
    pub provider: &'a str,
    /// The test user.
    pub email: &'a str,
    /// The password of the test user.
    pub password: &'a str,
    /// The clients that the provider application wrote.
    pub clients: &'a Value,
}

/// Gives the redirect URI of the suite.
#[must_use]
pub fn callback(suite: &str) -> String {
    format!("{suite}/test/a/{ALIAS}/callback")
}

/// Gives the configuration of the test plan.
#[must_use]
pub fn plan_config(input: &PlanInput<'_>) -> Value {
    let sign_in = json!({
        "task": "Sign in",
        "optional": true,
        "match": format!("{}/sign-in*", input.provider),
        "commands": [
            // The suite asks for an image of the page when a user must sign in again. The text of
            // the page satisfies that step, and the result of the module is then REVIEW.
            ["wait", "id", "title", 10, "Sign in", "update-image-placeholder-optional"],
            ["text", "id", "email", input.email],
            ["text", "id", "password", input.password],
            ["click", "id", "submit"]
        ]
    });
    let consent = json!({
        "task": "Consent",
        "optional": true,
        "match": format!("{}/consent*", input.provider),
        "commands": [["click", "id", "approve"]]
    });
    let complete = json!({
        "task": "Verify complete",
        "match": format!("{}/test/a/{ALIAS}/*", input.suite),
        "commands": [["wait", "id", "submission_complete", 10]]
    });
    let error = json!({
        "task": "Error page",
        "match": format!("{}/authorize?error=*", input.provider),
        "commands": [
            ["wait", "id", "error", 10, "invalid_redirect_uri", "update-image-placeholder"]
        ]
    });
    let authorize = format!("{}/auth/oauth2/authorize*", input.provider);
    let browser = |tasks: &[&Value]| json!([{"match": authorize, "tasks": tasks}]);
    let client = |name: &str| input.clients.get(name).cloned().unwrap_or_default();
    json!({
        "alias": ALIAS,
        "description": "pqauth",
        "server": {
            "discoveryUrl": format!("{}/auth/.well-known/openid-configuration", input.provider)
        },
        "client": client("client"),
        "client_secret_post": client("client_secret_post"),
        "client2": client("client2"),
        "options": {"browsercontrol_css_enable": false},
        "browser": browser(&[&sign_in, &consent, &complete]),
        "override": {
            "oidcc-ensure-registered-redirect-uri": {"browser": browser(&[&error])},
            // The correct redirect URI is only in the request object, which pqauth does not read.
            "oidcc-ensure-request-object-with-redirect-uri": {"browser": browser(&[&error])}
        }
    })
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;
    use crate::postgres::process_is_alive;
    use crate::workers::Running;
    use std::path::PathBuf;
    use std::process::Command;
    use std::time::Duration;

    /// The answers of the suite for six modules, from the first runs on 2026-12-17. Only the entries
    /// that matter are here, with the fields of the public log.
    const SAMPLES: &str = include_str!("../samples/conformance-runs.json");

    /// Gives the result of a module in the recorded samples.
    fn recorded(module: &str) -> ModuleRun {
        let samples: Value = serde_json::from_str(SAMPLES).unwrap();
        let sample = &samples[module];
        module_run(module, &sample["info"], &sample["log"]).unwrap()
    }

    fn deviation(module: &str, block: &str, condition: &str, result: &str) -> Deviation {
        Deviation {
            module: module.to_owned(),
            block: block.to_owned(),
            condition: condition.to_owned(),
            result: result.to_owned(),
            detail: "the cause".to_owned(),
            items: Vec::new(),
        }
    }

    /// Gives the same deviation with a different cause.
    fn with_cause(mut deviation: Deviation, detail: &str, items: &[&str]) -> Deviation {
        detail.clone_into(&mut deviation.detail);
        deviation.items = items.iter().map(|&item| item.to_owned()).collect();
        deviation
    }

    /// Gives the warning that each recorded module has about the key set.
    fn key_warning(module: &str) -> Deviation {
        with_cause(
            deviation(module, KEYS, "WarnOnUnusableJwksKeys", "WARNING"),
            "The JWK set in server JWKS contains 2 key(s) that the test suite cannot use (e.g. \
             unsupported key type, curve, or algorithm). The key at index 0 uses an unsupported \
             key type (kty 'AKP').",
            &[
                "uses an unrecognised algorithm (alg 'ML-DSA-65')",
                "uses an unsupported key type (kty 'AKP')",
            ],
        )
    }

    /// Compares the results of one module with the entries that the committed list has for it.
    fn compare_with_the_list(module: &str, info: &Value, log: &Value) -> Vec<Problem> {
        let list = include_str!("../../../../tests/conformance/expected.json");
        let mut list = parse_expected(list).unwrap();
        list.retain(|entry| entry.deviation.module == module);
        let run = module_run(module, info, log).unwrap();
        compare(&plan(&[module]), &[run], &list)
    }

    /// Makes sure that the committed list permits the recorded log of `module`. Then changes one
    /// field of the entry of `condition`, and makes sure that the list does not permit the log.
    fn change_fails_the_job(module: &str, condition: &str, pointer: &str, value: &Value) {
        let samples: Value = serde_json::from_str(SAMPLES).unwrap();
        let (info, mut log) = (&samples[module]["info"], samples[module]["log"].clone());
        assert_eq!(compare_with_the_list(module, info, &log), vec![]);
        let entries = log.as_array_mut().unwrap().iter_mut();
        let mut entries = entries.filter(|entry| entry["src"] == condition);
        let field = entries.next().unwrap().pointer_mut(pointer).unwrap();
        assert_ne!(field, value);
        *field = value.clone();
        let problems = compare_with_the_list(module, info, &log);
        assert!(
            matches!(
                problems.as_slice(),
                [Problem::NotExpected(new), Problem::DidNotOccur(old)]
                    if new.condition == condition && old.condition == condition
            ),
            "{pointer}: {problems:?}"
        );
    }

    #[test]
    fn qa_16_the_items_that_a_log_entry_names_must_be_the_items_of_the_list() {
        // The log has the absent claims in a sequence that changes in each run.
        let absent = [
            "website",
            "zoneinfo",
            "birthdate",
            "gender",
            "profile",
            "preferred_username",
            "given_name",
            "middle_name",
            "locale",
            "nickname",
            "family_name",
        ];
        let more = [absent.as_slice(), &["picture"]].concat();
        for items in [&more[..], &more[2..], &absent[1..], &[]] {
            change_fails_the_job(
                "oidcc-scope-profile",
                "VerifyScopesReturnedInUserInfoClaims",
                "/missing_items",
                &json!(items),
            );
        }
        let keys = "WarnOnUnusableJwksKeys";
        let detail = json!("uses an unrecognised algorithm (alg 'ML-DSA-44')");
        let module = "oidcc-userinfo-get";
        change_fails_the_job(module, keys, "/issues/1/detail", &detail);
        let signature = "ValidateIdTokenSignature";
        change_fails_the_job(module, signature, "/alg", &json!("ML-DSA-44"));
        let (module, page) = (
            "oidcc-ensure-registered-redirect-uri",
            "ExpectRedirectUriErrorPage",
        );
        change_fails_the_job(module, page, "/matched_regexp", &json!("invalid_request"));
    }

    #[test]
    fn qa_16_a_different_cause_of_an_expected_failure_fails_the_job() {
        change_fails_the_job(
            "oidcc-userinfo-get",
            "ValidateIdTokenSignature",
            "/msg",
            &json!("Unable to verify id_token signature based on server keys"),
        );
        change_fails_the_job(
            "oidcc-scope-profile",
            "VerifyScopesReturnedInUserInfoClaims",
            "/msg",
            &json!("'scope' not found in authorization endpoint request"),
        );
    }

    fn run(module: &str, deviations: &[Deviation]) -> ModuleRun {
        ModuleRun {
            module: module.to_owned(),
            status: "FINISHED".to_owned(),
            result: if deviations.is_empty() {
                "PASSED"
            } else {
                "FAILED"
            }
            .to_owned(),
            deviations: deviations.to_vec(),
        }
    }

    fn entry(deviation: &Deviation) -> Expected {
        Expected {
            deviation: deviation.clone(),
            record: "OAP-3".to_owned(),
            reason: "a reason".to_owned(),
        }
    }

    fn plan(names: &[&str]) -> Vec<String> {
        names.iter().map(|&name| name.to_owned()).collect()
    }

    #[test]
    fn qa_16_the_job_passes_if_the_results_and_the_list_are_the_same() {
        let failure = deviation("a", "", "Verify", "FAILURE");
        let runs = [run("a", std::slice::from_ref(&failure)), run("b", &[])];
        assert_eq!(
            compare(&plan(&["a", "b"]), &runs, &[entry(&failure)]),
            vec![]
        );
    }

    #[test]
    fn qa_16_a_failure_that_is_not_in_the_list_fails_the_job() {
        let failure = deviation("a", "", "Verify", "FAILURE");
        let runs = [run("a", std::slice::from_ref(&failure))];
        assert_eq!(
            compare(&plan(&["a"]), &runs, &[]),
            vec![Problem::NotExpected(failure.clone())]
        );
        // A different block, condition, result or module is a different deviation.
        for other in [
            deviation("a", "Second", "Verify", "FAILURE"),
            deviation("a", "", "Other", "FAILURE"),
            deviation("a", "", "Verify", "WARNING"),
            deviation("b", "", "Verify", "FAILURE"),
        ] {
            let problems = compare(&plan(&["a"]), &runs, &[entry(&other)]);
            assert!(problems.contains(&Problem::NotExpected(failure.clone())));
            assert!(problems.contains(&Problem::DidNotOccur(other)));
        }
    }

    #[test]
    fn qa_16_an_entry_that_did_not_occur_fails_the_job() {
        let failure = deviation("a", "", "Verify", "FAILURE");
        assert_eq!(
            compare(&plan(&["a"]), &[run("a", &[])], &[entry(&failure)]),
            vec![Problem::DidNotOccur(failure)]
        );
    }

    #[test]
    fn qa_16_a_module_that_did_not_run_or_has_no_final_result_fails_the_job() {
        let names = plan(&["a", "b"]);
        assert_eq!(
            compare(&names, &[run("a", &[])], &[]),
            vec![Problem::NotRun("b".to_owned())]
        );
        for (status, result) in [
            ("WAITING", ""),
            ("RUNNING", "UNKNOWN"),
            ("FINISHED", "UNKNOWN"),
            ("FINISHED", ""),
            // The suite stopped the module, and no entry gives the cause.
            ("INTERRUPTED", "PASSED"),
        ] {
            let mut open = run("b", &[]);
            status.clone_into(&mut open.status);
            result.clone_into(&mut open.result);
            assert_eq!(
                compare(&names, &[run("a", &[]), open], &[]),
                vec![Problem::NotFinal("b".to_owned(), status.to_owned())],
                "{status} {result}"
            );
        }
        // No list can make this problem correct. An empty plan is also a problem.
        assert_eq!(
            compare(&[], &[], &[]),
            vec![Problem::NotRun(PLAN.to_owned())]
        );
    }

    #[test]
    fn qa_16_a_module_that_stopped_early_fails_the_job_also_if_its_log_is_expected() {
        // Each module has an expected warning. Thus a deviation does not show a complete module.
        let warning = deviation("a", "", "Keys", "WARNING");
        for status in ["INTERRUPTED", "RUNNING", "WAITING"] {
            for result in ["FAILED", "WARNING", "PASSED", "UNKNOWN"] {
                let mut early = run("a", std::slice::from_ref(&warning));
                status.clone_into(&mut early.status);
                result.clone_into(&mut early.result);
                assert_eq!(
                    compare(&plan(&["a"]), &[early], &[entry(&warning)]),
                    vec![Problem::NotFinal("a".to_owned(), status.to_owned())],
                    "{status} {result}"
                );
            }
        }
    }

    #[test]
    fn qa_16_the_result_of_a_module_must_agree_with_its_log() {
        let log = |results: &[&str]| -> Vec<Deviation> {
            let one = |result: &&str| deviation("a", "", &format!("Find{result}"), result);
            results.iter().map(one).collect()
        };
        for (result, deviations, correct) in [
            ("PASSED", log(&[]), true),
            ("PASSED", log(&["WARNING"]), false),
            ("PASSED", log(&["FAILURE"]), false),
            ("WARNING", log(&["WARNING"]), true),
            ("WARNING", log(&["REVIEW"]), false),
            ("WARNING", log(&["WARNING", "FAILURE"]), false),
            ("REVIEW", log(&["WARNING", "REVIEW"]), true),
            ("REVIEW", log(&["WARNING"]), false),
            ("SKIPPED", log(&["WARNING", "SKIPPED"]), true),
            ("SKIPPED", log(&["WARNING"]), false),
            ("FAILED", log(&["WARNING", "FAILURE", "REVIEW"]), true),
            ("FAILED", log(&["WARNING"]), false),
            ("FAILED", log(&[]), false),
        ] {
            let mut run = run("a", &deviations);
            result.clone_into(&mut run.result);
            let expected: Vec<Expected> = deviations.iter().map(entry).collect();
            let problems = if correct {
                vec![]
            } else {
                vec![Problem::NotAgreed("a".to_owned(), result.to_owned())]
            };
            assert_eq!(
                compare(&plan(&["a"]), &[run], &expected),
                problems,
                "{result} {deviations:?}"
            );
        }
    }

    #[test]
    fn qa_16_a_module_that_occurs_two_times_fails_the_job() {
        let repeated = vec![Problem::Repeated("a".to_owned())];
        let one = [run("a", &[])];
        assert_eq!(compare(&plan(&["a", "a"]), &one, &[]), repeated);
        let two = [run("a", &[]), run("a", &[])];
        assert_eq!(compare(&plan(&["a"]), &two, &[]), repeated);
        assert_eq!(compare(&plan(&["a", "a"]), &two, &[]), repeated);
    }

    #[test]
    fn qa_16_a_module_that_the_plan_does_not_have_fails_the_job() {
        let runs = [run("a", &[]), run("b", &[])];
        assert_eq!(
            compare(&plan(&["a"]), &runs, &[]),
            vec![Problem::NotPlanned("b".to_owned())]
        );
        let runs = [run("a", &[]), run("b", &[]), run("b", &[])];
        assert_eq!(
            compare(&plan(&["a"]), &runs, &[]),
            vec![
                Problem::NotPlanned("b".to_owned()),
                Problem::Repeated("b".to_owned())
            ]
        );
    }

    #[test]
    fn qa_16_each_detail_of_the_committed_list_names_the_cause_and_is_stable() {
        let list =
            parse_expected(include_str!("../../../../tests/conformance/expected.json")).unwrap();
        for Expected { deviation, .. } in &list {
            let detail = &deviation.detail;
            assert_eq!(&redact(detail, &[]), detail);
            // A port, a time and an address have four digits or a colon with two slashes.
            let mut numbers = detail.split(|c: char| !c.is_ascii_digit());
            assert!(numbers.all(|number| number.len() < 4), "{detail}");
            assert!(!detail.contains("://"), "{detail}");
            if deviation.condition == "WarnOnUnusableJwksKeys" {
                assert!(detail.contains("(kty 'AKP')"), "{detail}");
            }
        }
    }

    #[test]
    fn qa_16_one_entry_of_the_list_permits_only_one_deviation() {
        let module = "a";
        let log = json!([
            {"src": "Verify", "result": "FAILURE", "msg": "the cause"},
            {"src": "Verify", "result": "FAILURE", "msg": "the cause"}
        ]);
        let info = json!({"status": "FINISHED", "result": "FAILED"});
        let run = module_run(module, &info, &log).unwrap();
        let failure = deviation(module, "", "Verify", "FAILURE");
        assert_eq!(run.deviations.len(), 2);
        assert_eq!(
            compare(&plan(&[module]), &[run], &[entry(&failure)]),
            vec![Problem::NotExpected(failure)]
        );
    }

    const KEYS: &str = "Validate the JWK set in server JWKS";

    #[test]
    fn qa_16_the_result_of_a_module_comes_from_the_log_of_the_suite() {
        let module = "oidcc-userinfo-get";
        let token = "Verify authorization endpoint response";
        assert_eq!(
            recorded(module),
            ModuleRun {
                module: module.to_owned(),
                status: "FINISHED".to_owned(),
                result: "FAILED".to_owned(),
                deviations: [
                    key_warning(module),
                    with_cause(
                        deviation(module, token, "ValidateIdTokenSignature", "FAILURE"),
                        "The 'id_token' JWS header 'alg' is not a registered JWS signature or MAC \
                         algorithm, so its signature cannot be verified",
                        &["ML-DSA-65"],
                    ),
                ]
                .into(),
            }
        );
        assert!(module_run(module, &json!({}), &json!({})).is_err());
    }

    #[test]
    fn qa_16_an_image_that_the_suite_no_longer_needs_is_not_a_deviation() {
        let module = "oidcc-response-type-missing";
        assert_eq!(recorded(module).deviations, [key_warning(module)]);
    }

    #[test]
    fn qa_16_an_entry_of_the_module_itself_has_one_name_in_each_module() {
        let module = "oidcc-scope-address";
        let skipped = with_cause(
            deviation(module, "", MODULE, "SKIPPED"),
            "The test was skipped: scopes_supported from the discovery endpoint indicates the \
             server doesn't support the scopes required for this test; so the test has been skipped",
            &[],
        );
        assert!(recorded(module).deviations.contains(&skipped));
        let module = "oidcc-ensure-request-object-with-redirect-uri";
        let stopped = recorded(module);
        assert_eq!(stopped.status, "INTERRUPTED");
        let failure = with_cause(
            deviation(module, "", MODULE, "FAILURE"),
            "Web Runner Exception: WebRunner unexpected url for task: Verify complete",
            &[],
        );
        assert!(stopped.deviations.contains(&failure));
    }

    #[test]
    fn qa_16_a_module_with_no_cause_in_its_log_has_one_deviation() {
        for result in ["SKIPPED", "REVIEW", "WARNING"] {
            let info = json!({"status": "FINISHED", "result": result});
            let run = module_run("a", &info, &json!([])).unwrap();
            let no_cause = with_cause(deviation("a", "", MODULE, result), "", &[]);
            assert_eq!(run.deviations, [no_cause]);
        }
        let info = json!({"status": "FINISHED", "result": "PASSED"});
        let run = module_run("a", &info, &json!([])).unwrap();
        assert_eq!(run.deviations, vec![]);
        // A module that still operates has no result, and no deviation.
        let info = json!({"status": "WAITING"});
        let run = module_run("a", &info, &json!([])).unwrap();
        assert_eq!((run.result.as_str(), run.deviations.len()), ("", 0));
    }

    #[test]
    fn qa_16_each_entry_of_the_list_names_a_record_and_a_reason() {
        let correct = json!({
            "module": "a", "block": "", "condition": "Verify", "result": "FAILURE",
            "detail": "the cause", "items": [], "record": "OAP-3", "reason": "a reason"
        });
        let parsed = parse_expected(&json!([correct]).to_string()).unwrap();
        assert_eq!(parsed, [entry(&deviation("a", "", "Verify", "FAILURE"))]);
        for (field, value) in [
            ("module", json!("")),
            ("condition", Value::Null),
            ("block", Value::Null),
            ("result", json!("PASSED")),
            ("detail", Value::Null),
            ("detail", json!(" ")),
            ("items", Value::Null),
            ("items", json!([""])),
            ("items", json!([1])),
            ("record", json!("a record")),
            ("record", json!("OAP")),
            ("reason", json!(" ")),
        ] {
            let mut entry = correct.clone();
            entry[field] = value;
            let error = parse_expected(&json!([entry]).to_string()).unwrap_err();
            assert!(error.contains(field), "{error}");
        }
        let error = parse_expected(&json!([correct, correct]).to_string()).unwrap_err();
        assert!(error.contains("two entries"), "{error}");
        assert!(parse_expected("{}").is_err());
    }

    #[test]
    fn oap_3_the_committed_list_is_correct_and_each_signature_failure_names_the_record() {
        let list =
            parse_expected(include_str!("../../../../tests/conformance/expected.json")).unwrap();
        assert_ne!(list, []);
        for entry in &list {
            // A failure hides a defect more easily than a warning. Thus only this one is permitted.
            if entry.deviation.result == "FAILURE" {
                assert_eq!(entry.deviation.condition, "ValidateIdTokenSignature");
                assert_eq!(entry.record, "OAP-3");
            }
        }
    }

    #[test]
    fn qa_16_the_redaction_removes_each_secret_and_keeps_the_names() {
        let secrets = ["the password".to_owned()];
        let long = "Zk3".repeat(12);
        for secret in [
            "the password",
            "pqo_abc",
            "pqa_A-b_9",
            "eyJhbGciOi.eyJpc3MiOi",
            &long,
        ] {
            let text = format!("before \"{secret}\" after");
            let clean = redact(&text, &secrets);
            assert!(clean.starts_with("before \"[removed]"), "{clean}");
            assert!(clean.ends_with("\" after"), "{clean}");
            assert!(!clean.contains("eyJ") && !clean.contains("pqo_"), "{clean}");
        }
        let text = "oidcc-ensure-registered-redirect-uri EnsureIdTokenDoesNotContainNonRequestedClaims \
                    https://localhost:9443/test/a/pqauth/callback 2026-12-17";
        assert_eq!(redact(text, &secrets), text);
        // An empty secret has no effect.
        assert_eq!(redact("a b", &[String::new()]), "a b");
    }

    #[test]
    fn qa_16_the_public_log_has_only_the_named_fields_and_no_secret() {
        let log = json!([{
            "src": "Verify", "result": "FAILURE", "msg": "the code is pqo_secret", "blockId": "1",
            "requirements": ["OIDCC-3.1"], "http": "response", "response_status_code": 400,
            "headers": {"cookie": "a"}, "client_secret": "b", "_id": "c"
        }]);
        assert_eq!(
            public_log(&log, &[]),
            json!([{
                "src": "Verify", "result": "FAILURE", "msg": "the code is [removed]", "blockId": "1",
                "requirements": ["OIDCC-3.1"], "http": "response", "response_status_code": 400
            }])
        );
    }

    #[test]
    fn qa_16_the_public_log_has_no_secret_in_each_field_that_it_keeps() {
        let secrets = ["the password".to_owned()];
        for name in PUBLIC_FIELDS {
            for secret in ["the password", "pqo_secret"] {
                let log = json!([{name: secret}]);
                assert_eq!(public_log(&log, &secrets), json!([{name: "[removed]"}]));
                let log = json!([{name: [1, true, {"a": [secret, "b"], secret: null}]}]);
                assert_eq!(
                    public_log(&log, &secrets),
                    json!([{name: [1, true, {"a": ["[removed]", "b"], "[removed]": null}]}])
                );
            }
        }
    }

    const PORTS: Ports = Ports {
        database: 1001,
        suite: 1002,
        provider: 1003,
        suite_proxy: 1004,
        provider_proxy: 1005,
    };

    #[test]
    fn qa_16_each_server_of_the_job_listens_only_on_the_loopback_address() {
        let scripts = start_scripts("/run", "/suite.jar", "/provider", PORTS);
        let script = |name: &str| &scripts.iter().find(|script| script.0 == name).unwrap().1;
        assert!(script("mongodb").contains("--bind_ip 127.0.0.1 --port 1001"));
        assert!(script("suite").contains("--server.address=127.0.0.1"));
        assert!(script("suite").contains("--server.port=1002"));
        assert!(script("suite").contains("mongodb://127.0.0.1:1001/"));
        assert!(script("suite").contains("--fintechlabs.base_url=https://localhost:1004"));
        assert!(script("provider").contains("exec '/provider' '/run/provider.json'"));
        assert!(script("proxy").contains("/run/nginx.conf"));
        let config = proxy_config("/run", PORTS);
        let listen: Vec<&str> = config
            .lines()
            .filter(|line| line.contains("listen"))
            .collect();
        assert_eq!(listen.len(), 2);
        assert!(
            listen.iter().all(|line| line.contains("listen 127.0.0.1:")),
            "{listen:?}"
        );
        // `scripts/no-network.sh` makes the current user root in its own namespace. Without this
        // line, nginx then gives its files to a user that the namespace does not have.
        assert!(config.lines().any(|line| line == "user root root;"));
        for port in [1004, 1005] {
            assert!(
                config.contains(&format!("listen 127.0.0.1:{port} ssl;")),
                "{config}"
            );
        }
        for port in [1002, 1003] {
            assert!(
                config.contains(&format!("proxy_pass http://127.0.0.1:{port};")),
                "{config}"
            );
        }
    }

    /// Starts the supervisor with one server that writes its identifier and waits.
    fn supervised(name: &str, script: &str) -> (Running, PathBuf) {
        let run = format!("pqauth-supervisor-{}-{name}", std::process::id());
        let run = std::env::temp_dir().join(run);
        for directory in ["start", "log"] {
            std::fs::create_dir_all(run.join(directory)).unwrap();
        }
        let mut command = Command::new("bash");
        command.args(["-c", SUPERVISOR, "supervisor"]).arg(&run);
        let running = Running::start(&mut command, Duration::from_secs(20)).unwrap();
        std::fs::write(run.join("start/server"), script).unwrap();
        std::fs::write(run.join("ready"), "").unwrap();
        (running, run)
    }

    fn wait_for(condition: impl Fn() -> bool) {
        for _ in 0..1000 {
            if condition() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("the condition did not occur");
    }

    #[test]
    fn qa_16_the_end_of_the_job_stops_each_server_and_deletes_the_directory() {
        let script = "echo $$ >\"${0%/start/*}/pid\"; exec sleep 600";
        let (running, run) = supervised("stop", script);
        let pid = || std::fs::read_to_string(run.join("pid")).unwrap_or_default();
        wait_for(|| pid().ends_with('\n'));
        let pid: u32 = pid().trim().parse().unwrap();
        assert!(process_is_alive(pid));
        running.stop().unwrap();
        assert!(!process_is_alive(pid));
        assert!(!run.exists());
    }

    #[test]
    fn qa_16_the_job_knows_that_a_server_ended_and_can_read_its_log() {
        let (running, run) = supervised("end", "echo a cause; exit 3");
        assert_eq!(
            running.line(Duration::from_secs(20)).as_deref(),
            Some("server")
        );
        assert_eq!(
            std::fs::read_to_string(run.join("log/server.log")).unwrap(),
            "a cause\n"
        );
        running.stop().unwrap();
        assert!(!run.exists());
    }

    #[test]
    fn qa_5_the_configuration_of_the_plan_has_the_clients_and_the_test_user() {
        let clients = json!({
            "client": {"client_id": "1", "client_secret": "a"},
            "client_secret_post": {"client_id": "2", "client_secret": "b"},
            "client2": {"client_id": "3", "client_secret": "c"}
        });
        let config = plan_config(&PlanInput {
            suite: "https://localhost:9443",
            provider: "https://localhost:9444",
            email: "user@example.com",
            password: "the password",
            clients: &clients,
        });
        assert_eq!(config["alias"], ALIAS);
        assert_eq!(
            config["server"]["discoveryUrl"],
            "https://localhost:9444/auth/.well-known/openid-configuration"
        );
        for name in ["client", "client_secret_post", "client2"] {
            assert_eq!(config[name], clients[name], "{name}");
        }
        let browser = config["browser"].to_string();
        assert!(
            browser.contains(r#"["text","id","email","user@example.com"]"#),
            "{browser}"
        );
        assert!(
            browser.contains(r#"["text","id","password","the password"]"#),
            "{browser}"
        );
        assert!(
            browser.contains("https://localhost:9443/test/a/pqauth/*"),
            "{browser}"
        );
        // The suite must see the error page of the application for an incorrect redirect URI (OAP-7).
        for module in [
            "oidcc-ensure-registered-redirect-uri",
            "oidcc-ensure-request-object-with-redirect-uri",
        ] {
            let error = config["override"][module]["browser"].to_string();
            assert!(error.contains("invalid_redirect_uri"), "{module}: {error}");
            assert!(!error.contains("/test/a/"), "{module}: {error}");
        }
    }
}
