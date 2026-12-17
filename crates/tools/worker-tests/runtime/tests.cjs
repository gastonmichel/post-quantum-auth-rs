// Runs the selected tests of the test Worker one after the other (QA-16). run.cjs gives the events
// of this file, and remote.cjs also gives them.
"use strict";

// `get` sends a request to the Worker. `write` writes an event. `before` runs before each test.
module.exports = async function runTests({ names, get, write, before = async () => {} }) {
  write({ tests: names });
  for (const name of names) {
    await before();
    let error = null;
    try {
      const result = await get(`tests/${name}`);
      if (result.status !== 200) {
        throw new Error(`status ${result.status}: ${result.text}`);
      }
      const { error: text, notes } = JSON.parse(result.text);
      notes.forEach((note) => write({ note }));
      error = text;
    } catch (thrown) {
      error = String(thrown);
    }
    write({ test: name, error });
  }
};
