// Runs the tests of the test Worker on the real D1 and the real Durable Object of Cloudflare
// (QA-16). A person starts it by hand. CI never runs it, and no test of the repository uses it
// with the real service.
//
// How to run it:
//
//   1. Sign in: scripts/dev.sh wrangler login --scopes account:read user:read
//      workers_scripts:write d1:write. As an alternative, set CLOUDFLARE_API_TOKEN to a token
//      with these permissions: Account Settings read, User Details read, Workers Scripts edit,
//      D1 edit. The script needs no other permission. wrangler gives a warning about KV, which
//      has no effect.
//   2. The account must have a workers.dev subdomain. The script does not register one.
//   3. Set CLOUDFLARE_ACCOUNT_ID to the identifier of the account.
//   4. Run: scripts/dev.sh cargo xtask test-workers --remote [text in the names of the tests]
//
// The script creates one D1 database and one Worker with a Durable Object. The two have the same
// random name, pqauth-test-<16 digits>. The script deletes them after the tests, after a failure,
// after a signal, and when its standard input closes. Wait for the list of the deleted resources
// before you close the terminal. After SIGKILL or a power failure, delete them by hand.
//
// Usage of the script: node remote.cjs <directory of the build> [text in the names of the tests]
// The events on the standard output are the events of run.cjs. The script writes the end only if
// each test has a result and the deletion is complete.
"use strict";

const { spawn } = require("node:child_process");
const { randomBytes } = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const runTests = require("./tests.cjs");

// The free plan permits 50 queries for each request. These tests send more.
const SKIPPED = ["sto_17_d1_refuses_no_statement_of_a_migration"];

// How many times the script sends a request or a deletion again, and the time between them.
const REQUESTS = 60;
const DELETIONS = 3;
const PAUSE = 2_000;

// The maximum time of one request and of one command, in milliseconds.
const REQUEST = 60_000;
const COMMAND = 120_000;

// The only variables that wrangler gets: its sign-in, the network and the system. A different
// variable can select a different Worker, or can make wrangler register a workers.dev subdomain.
const VARIABLES = [
  "CLOUDFLARE_ACCOUNT_ID",
  "CLOUDFLARE_API_TOKEN",
  "HOME",
  "PATH",
  "TMPDIR",
  "XDG_CONFIG_HOME",
  "XDG_RUNTIME_DIR",
  "DBUS_SESSION_BUS_ADDRESS",
  "HTTP_PROXY",
  "HTTPS_PROXY",
  "NO_PROXY",
  "http_proxy",
  "https_proxy",
  "no_proxy",
  "SSL_CERT_FILE",
  "NIX_SSL_CERT_FILE",
  "NODE_EXTRA_CA_CERTS",
].filter((name) => process.env[name] !== undefined);

const NAME = `pqauth-test-${randomBytes(8).toString("hex")}`;
const SECRET = randomBytes(32).toString("hex");
const ACCOUNT = process.env.CLOUDFLARE_ACCOUNT_ID ?? "";

// Removes the secret and the account from a text. The standard output has only the events.
const hide = (text) =>
  [SECRET, ACCOUNT].filter(Boolean).reduce((rest, part) => rest.replaceAll(part, "<hidden>"), text);

// A text of wrangler or of a request can also have the subdomain and the email address of the
// person.
const hideMore = (text) =>
  hide(text)
    .replace(/([a-z0-9-]+\.)+workers\.dev/gi, "<host>")
    .replace(/\S+@\S+/g, "<address>");

// A closed terminal or a killed xtask must not stop the deletion.
function print(descriptor, text) {
  try {
    fs.writeSync(descriptor, `${text}\n`);
  } catch {
    // Nobody reads the output.
  }
}
const say = (text) => print(2, hideMore(text));
const write = (event) => print(1, hide(JSON.stringify(event)));

// A signal does not stop a command of wrangler. The script waits for its end, and then it starts
// no new step and deletes the resources.
const stop = new AbortController();
function watch() {
  const end = (reason) => () => stop.abort(new Error(`the run stopped: ${reason}`));
  for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"]) {
    process.on(signal, end(signal));
  }
  process.stdin.on("end", end("the standard input closed"));
  process.stdin.on("error", end("the standard input closed"));
  process.stdin.resume();
}

const pause = () => new Promise((resolve) => setTimeout(resolve, PAUSE));

// The files of wrangler. The script deletes the directory at its end.
let directory;
const file = (name) => path.join(directory, name);

// Writes the configuration. It has no data of the account. `id` is the identifier of the database.
function configure(build, id) {
  const configuration = {
    name: NAME,
    main: path.resolve(build, "index.js"),
    compatibility_date: "2026-11-01",
    workers_dev: true,
    preview_urls: false,
    send_metrics: false,
    d1_databases: id ? [{ binding: "DB", database_name: NAME, database_id: id }] : [],
    durable_objects: { bindings: [{ name: "OBJECT", class_name: "TestObject" }] },
    migrations: [{ tag: "v1", new_sqlite_classes: ["TestObject"] }],
    // The Worker sends requests to itself. Thus two requests can run at the same time.
    services: [{ binding: "SELF", service: NAME }],
  };
  fs.writeFileSync(file("wrangler.json"), JSON.stringify(configuration, null, 2));
}

// Runs wrangler and gives its output. The command has its own process group. Thus a signal of the
// terminal does not stop a creation or a deletion in the middle.
function wrangler(args, input = "") {
  const env = {
    ...Object.fromEntries(VARIABLES.map((name) => [name, process.env[name]])),
    WRANGLER_SEND_METRICS: "false",
    WRANGLER_HIDE_BANNER: "true",
    WRANGLER_LOG_PATH: file("logs"),
    WRANGLER_OUTPUT_FILE_PATH: file("output"),
  };
  return new Promise((resolve, reject) => {
    const child = spawn("wrangler", [...args, "--config", file("wrangler.json")], {
      env,
      detached: true,
      timeout: COMMAND,
      killSignal: "SIGKILL",
    });
    let text = "";
    child.stdout.on("data", (data) => (text += data));
    child.stderr.on("data", (data) => (text += data));
    child.stdin.on("error", () => {});
    child.on("error", reject);
    child.on("close", (code) => {
      if (code === 0) {
        resolve(text);
      } else {
        const command = args.slice(0, 2).join(" ");
        reject(new Error(`wrangler ${command} failed (${code}):\n${text}`));
      }
    });
    child.stdin.end(input);
  });
}

// The resources of this run, the last one first. The script deletes only these.
const resources = [];

// Creates a resource. The service can create it and then give an error. Thus the list has the
// resource before the command starts.
async function create(kind, args, input, remove) {
  stop.signal.throwIfAborted();
  const resource = { kind, remove, created: false };
  resources.unshift(resource);
  const text = await wrangler(args, input);
  resource.created = true;
  say(`created: ${kind}: ${NAME}`);
  return text;
}

// Deletes each resource, also if a different deletion fails. Gives true if all are deleted.
async function removeAll() {
  let complete = true;
  for (const { kind, remove, created } of resources) {
    let error = null;
    for (let attempt = 0; attempt < DELETIONS; attempt += 1) {
      if (attempt > 0) {
        await pause();
      }
      error = await wrangler(remove).then(() => null, (thrown) => thrown);
      if (error === null) {
        break;
      }
    }
    if (error === null) {
      say(`deleted: ${kind}: ${NAME}`);
      continue;
    }
    complete = false;
    say(`${error.message}\nWARNING: not deleted: ${kind}: ${NAME}`);
    if (!created) {
      say("Its creation failed. Thus it is possible that it does not exist.");
    }
    say(`Examine the account. Delete it by hand: wrangler ${remove.join(" ")}`);
  }
  return complete;
}

// Gives the host name of the Worker from the output file of wrangler.
function host() {
  const lines = fs.readFileSync(file("output"), "utf8").trim().split("\n");
  const targets = lines.flatMap((line) => JSON.parse(line).targets ?? []);
  const found = targets
    .map((target) => target.replace(/^https:\/\//, ""))
    .find((target) => target.startsWith(`${NAME}.`) && target.endsWith(".workers.dev"));
  if (!found) {
    throw new Error("wrangler gave no workers.dev address for the Worker");
  }
  return found;
}

// Sends a request. The status 0 is a request with no response.
async function send(address, route) {
  try {
    const response = await fetch(`https://${address}/${route}`, {
      headers: { "x-pqauth-test-secret": SECRET },
      redirect: "error",
      signal: AbortSignal.any([stop.signal, AbortSignal.timeout(REQUEST)]),
    });
    return { status: response.status, text: await response.text() };
  } catch (error) {
    return { status: 0, text: `${error} ${error.cause ?? ""}` };
  }
}

// Sends a request again until `accepts` is true for its result. A new address can need some
// seconds before it operates.
async function request(address, route, accepts) {
  let result;
  for (let attempt = 0; attempt < REQUESTS; attempt += 1) {
    if (attempt > 0) {
      await pause();
    }
    stop.signal.throwIfAborted();
    result = await send(address, route);
    if (accepts(result)) {
      return result;
    }
  }
  throw new Error(`no correct answer for /${route}: status ${result.status}: ${result.text}`);
}

async function run(build, filter) {
  configure(build);
  const text = await create("the D1 database", ["d1", "create", NAME], "", [
    "d1",
    "delete",
    NAME,
    "--skip-confirmation",
  ]);
  const id = text.match(/[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}/);
  if (!id) {
    throw new Error("wrangler gave no identifier for the database");
  }
  configure(build, id[0]);
  // The command makes an empty Worker with the secret. Thus the tests never have a public URL
  // without the secret, and the binding SELF finds the Worker.
  await create(
    "the Worker with its Durable Object TestObject",
    ["secret", "put", "TEST_SECRET", "--name", NAME],
    SECRET,
    ["delete", "--name", NAME, "--force"],
  );
  stop.signal.throwIfAborted();
  await wrangler(["deploy"]);
  const address = host();
  const ready = (route) => request(address, route, ({ status }) => status === 200);
  const list = (await ready("tests")).text.split("\n").filter((name) => name.includes(filter));
  for (const name of list.filter((name) => SKIPPED.includes(name))) {
    say(`test ${name} ... skipped: it sends more than 50 queries in one request`);
  }
  await runTests({
    names: list.filter((name) => !SKIPPED.includes(name)),
    // The status 404 comes from a server that does not have the Worker at this time.
    get: (route) => request(address, route, ({ status }) => status !== 404),
    write,
    // All the tests have the same database.
    before: () => ready("clean"),
  });
  stop.signal.throwIfAborted();
}

async function main() {
  if (!/^[0-9a-f]{32}$/.test(ACCOUNT)) {
    throw new Error("CLOUDFLARE_ACCOUNT_ID must have the identifier of the account");
  }
  const [build, filter = ""] = process.argv.slice(2);
  watch();
  directory = fs.mkdtempSync(path.join(os.tmpdir(), "pqauth-remote-"));
  let complete = false;
  try {
    await run(build, filter);
    complete = true;
  } catch (error) {
    say(error.message);
  }
  // The deletion starts only after the last command of wrangler ended.
  complete = (await removeAll()) && complete;
  fs.rmSync(directory, { recursive: true, force: true });
  if (complete) {
    write({ end: true });
  }
  return complete ? 0 : 1;
}

main().then(
  (code) => process.exit(code),
  (error) => {
    say(String(error));
    process.exit(1);
  },
);
