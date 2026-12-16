// Replaces the network and the clock of remote.cjs (QA-16). `node --require` loads this file.
"use strict";

const fs = require("node:fs");
const path = require("node:path");

const file = (name) => path.join(process.env.FAKE, name);
const read = (name) => (fs.existsSync(file(name)) ? fs.readFileSync(file(name), "utf8") : "");

// The script waits with this function only.
globalThis.setTimeout = (done) => setImmediate(done);

// The first requests come before the new URL operates.
let early = 2;

globalThis.fetch = async (url, { headers, signal }) => {
  const { origin, pathname } = new URL(url);
  const secret = headers["x-pqauth-test-secret"];
  const respond = (status, text) => ({ status, text: async () => text });
  if (!/^https:\/\/pqauth-test-[0-9a-f]+\.private\.workers\.dev$/.test(origin)) {
    throw new Error(`an incorrect origin ${origin}`);
  }
  if (secret !== read("secret") || secret === "") {
    return respond(404, "not found");
  }
  if (read("never") !== "") {
    throw new Error("no such host");
  }
  if (early > 0) {
    early -= 1;
    if (early === 0) {
      return respond(404, "no Worker");
    }
    throw new Error("no such host");
  }
  fs.appendFileSync(file("log"), `request ${pathname}\n`);
  if (pathname === "/tests") {
    return respond(200, read("tests"));
  }
  if (pathname === read("hang")) {
    if (read("kill") !== "") {
      process.kill(process.pid, read("kill"));
    }
    // This request ends only when the script stops it.
    return new Promise((_, reject) => {
      signal.addEventListener("abort", () => reject(signal.reason));
    });
  }
  if (pathname === "/tests/fails") {
    return respond(200, JSON.stringify({ error: "the test failed", notes: ["a note"] }));
  }
  return respond(200, JSON.stringify({ error: null, notes: [] }));
};
