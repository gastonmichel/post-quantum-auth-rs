// Runs the tests of the test Worker in the local Workers runtime (QA-16).
// `cargo xtask test-workers` starts this script.
//
// The script uses miniflare, which is in the wrangler package of the Nix flake. It does not use
// the wrangler command, because that command sends telemetry and looks for a new version.
//
// Usage: node run.cjs <directory of the build> [text in the names of the tests]
// The script writes one line of JSON for each event:
//   {"size": <bytes>, "compressed": <bytes with gzip>}
//   {"tests": [<name of each selected test>]}
//   {"note": <text that the output must show>}
//   {"test": <name>, "error": <text or null>}
//   {"end": true}
// The script stops the runtime after the last test, and then it writes the end. It also stops the runtime when its standard
// input closes. Thus the runtime stops when the xtask is killed.
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const zlib = require("node:zlib");
const { Miniflare, Response, convertV4MiniflareOptions } = require("miniflare");

// Each test has its own database, with the number of the test.
const DATABASES = 64;

// A test that has no result after this time is a failure.
const MILLISECONDS = 60_000;

const SECRET = "local";

const write = (event) => fs.writeSync(1, `${JSON.stringify(event)}\n`);

function start(directory) {
  const modules = [
    { type: "ESModule", path: path.join(directory, "index.js") },
    { type: "CompiledWasm", path: path.join(directory, "index_bg.wasm") },
  ];
  const contents = modules.map((module) => fs.readFileSync(module.path));
  const sum = (sizes) => sizes.reduce((total, size) => total + size, 0);
  write({
    size: sum(contents.map((content) => content.length)),
    compressed: sum(contents.map((content) => zlib.gzipSync(content, { level: 9 }).length)),
  });

  const databases = {};
  for (let index = 0; index < DATABASES; index += 1) {
    databases[`DB_${index}`] = `test-${index}`;
  }
  return new Miniflare(
    convertV4MiniflareOptions({
      name: "tests",
      modules,
      modulesRoot: directory,
      compatibilityDate: "2026-11-01",
      // Only this machine can connect. The system selects a free port.
      host: "127.0.0.1",
      port: 0,
      // Do not fetch the data of request.cf from the internet.
      cf: false,
      // Each request of the Worker to the internet fails.
      outboundService: () => new Response("the tests have no network", { status: 599 }),
      d1Databases: databases,
      // Only this machine can send a request. Thus the secret is not random.
      bindings: { TEST_SECRET: SECRET },
      durableObjects: { OBJECT: { className: "TestObject", useSQLite: true } },
      // The Worker sends requests to itself. Thus two requests can run at the same time.
      serviceBindings: { SELF: "tests" },
    }),
  );
}

async function get(runtime, route) {
  const signal = AbortSignal.timeout(MILLISECONDS);
  const response = await runtime.dispatchFetch(`http://worker/${route}`, {
    headers: { "x-pqauth-test-secret": SECRET },
    signal,
  });
  return { ok: response.status === 200, text: await response.text() };
}

async function run(runtime, filter) {
  const list = await get(runtime, "tests");
  const names = list.text.split("\n");
  if (!list.ok || names.length > DATABASES) {
    throw new Error(`the list of the tests is not correct: ${list.text}`);
  }
  const selected = names.filter((name) => name.includes(filter));
  write({ tests: selected });
  for (const name of selected) {
    let error = null;
    try {
      const result = await get(runtime, `tests/${name}`);
      if (!result.ok) {
        throw new Error(result.text);
      }
      const { error: text, notes } = JSON.parse(result.text);
      notes.forEach((note) => write({ note }));
      error = text;
    } catch (thrown) {
      error = String(thrown);
    }
    write({ test: name, error });
  }
  return true;
}

async function main() {
  const [directory, filter = ""] = process.argv.slice(2);
  const runtime = start(directory);
  const stopped = new Promise((resolve) => {
    process.stdin.on("end", () => resolve(false));
    process.stdin.on("error", () => resolve(false));
    process.stdin.resume();
  });
  let complete = false;
  try {
    complete = await Promise.race([run(runtime, filter), stopped]);
  } finally {
    await runtime.dispose();
  }
  // The end shows that each test has a result and that the runtime stopped.
  if (complete) {
    write({ end: true });
  }
}

main().then(
  () => process.exit(0),
  (error) => {
    console.error(error);
    process.exit(1);
  },
);
