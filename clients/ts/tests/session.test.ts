import { deepEqual, equal, notEqual } from "node:assert/strict";
import { test } from "node:test";

import { createClient, createSessionStore, type SessionState } from "../src/index.ts";
import { empty, fakeFetch, json, problem, problemDocument, type Sent, settled } from "./fake.ts";

const baseUrl = "/auth";
const ANONYMOUS = { session: null };

/** The answer of `GET /v1/session` for the user `id`. */
function signedIn(id: string) {
  return {
    session: { id: `session-${id}`, expires_at: "2026-12-17T00:00:00Z", assurance: 1 },
    user: { id, email_verified: true },
  };
}

/** Makes a client and its store with the answers of a fake `fetch`. */
function store(...answers: Parameters<typeof fakeFetch>) {
  const { fetch, sent } = fakeFetch(...answers);
  const client = createClient({ baseUrl, fetch });
  const session = createSessionStore(client);
  const states: SessionState[] = [];
  session.subscribe((state) => states.push(state));
  const reads = () => sent.filter((request) => isRead(request)).length;
  return { client, session, states, sent, reads };
}

function isRead({ url, init }: Sent): boolean {
  return url === "/auth/v1/session" && init.method === "GET";
}

/** An answer that the test gives later. */
function later() {
  let resolve: (response: Response) => void = () => {};
  const response = new Promise<Response>((give) => (resolve = give));
  return { answer: () => response, resolve: (value: Response) => resolve(value) };
}

test("api_11_the_session_store_reads_the_session_at_its_start", async () => {
  const { session, states, reads } = store(json(signedIn("ada")));
  deepEqual(session.get(), { status: "loading" });
  await settled();
  const expected = { status: "signed_in", ...signedIn("ada") };
  deepEqual(session.get(), expected);
  deepEqual(states, [expected]);
  equal(reads(), 1);
});

test("api_11_api_13_a_null_session_gives_the_state_anonymous", async () => {
  const { session } = store(json(ANONYMOUS));
  await settled();
  deepEqual(session.get(), { status: "anonymous" });
});

test("api_11_the_state_signed_in_has_the_preferred_organization", async () => {
  const { session } = store(json({ ...signedIn("ada"), preferred_organization_id: "org" }));
  await settled();
  deepEqual(session.get(), {
    status: "signed_in",
    ...signedIn("ada"),
    preferred_organization_id: "org",
  });
});

test("api_11_a_read_that_fails_gives_the_state_error", async () => {
  const { session } = store(problem("internal", 500), new TypeError("failed"), json(ANONYMOUS));
  await settled();
  deepEqual(session.get(), {
    status: "error",
    error: { code: "internal", problem: problemDocument("internal", 500) },
  });
  deepEqual(await session.refresh(), { status: "error", error: { code: "network_error" } });
  deepEqual(await session.refresh(), { status: "anonymous" });
});

test("api_11_an_answer_with_no_session_member_is_not_anonymous", async () => {
  for (const data of [{}, { session: signedIn("ada").session }, { user: signedIn("ada").user }]) {
    const { session } = store(json(data));
    await settled();
    deepEqual(session.get(), { status: "error", error: { code: "invalid_response", status: 200 } });
  }
});

test("api_11_a_refresh_keeps_the_state_until_the_answer", async () => {
  const second = later();
  const { session, states } = store(json(signedIn("ada")), second.answer);
  await settled();
  const before = session.get();
  const refreshed = session.refresh();
  await settled();
  equal(session.get(), before);
  second.resolve(json(signedIn("bob")));
  deepEqual(await refreshed, { status: "signed_in", ...signedIn("bob") });
  equal(session.get(), await refreshed);
  equal(states.length, 2);
});

test("api_11_the_same_answer_is_not_a_change", async () => {
  const failure = (id: string) => problem("internal", 500, { request_id: id });
  const { session, states } = store(
    json(signedIn("ada")),
    json(signedIn("ada")),
    failure("req_1"),
    failure("req_2"),
  );
  await settled();
  const before = session.get();
  await session.refresh();
  equal(session.get(), before);
  equal(states.length, 1);
  await session.refresh();
  await session.refresh();
  equal(states.length, 2);
});

test("api_11_a_different_member_of_an_error_is_a_change", async () => {
  const wait = (seconds: string) => ({ "retry-after": seconds });
  const cases: [string, Response, Response][] = [
    [
      "retryAfter",
      problem("rate_limited", 429, {}, wait("60")),
      problem("rate_limited", 429, {}, wait("5")),
    ],
    ["the status", empty(502), empty(503)],
    ["the status of the problem", problem("internal", 500), problem("internal", 503)],
    ["the code of the server", problem("new_a", 400), problem("new_b", 400)],
    ["the detail", problem("internal", 500, { detail: "a" }), problem("internal", 500, { detail: "b" })],
  ];
  for (const [name, first, second] of cases) {
    const { session, states } = store(first, second);
    await settled();
    const before = session.get();
    equal(await session.refresh(), session.get());
    notEqual(session.get(), before, name);
    equal(states.length, 2, name);
  }
});

test("api_11_an_old_answer_never_replaces_a_newer_one", async () => {
  const [first, second, third] = [later(), later(), later()];
  const { session, states } = store(first.answer, second.answer, third.answer);
  const a = session.refresh();
  const b = session.refresh();
  third.resolve(json(signedIn("new")));
  await settled();
  deepEqual(session.get(), { status: "signed_in", ...signedIn("new") });
  first.resolve(json(ANONYMOUS));
  second.resolve(json(signedIn("old")));
  const expected = { status: "signed_in", ...signedIn("new") };
  deepEqual(await a, expected);
  deepEqual(await b, expected);
  deepEqual(session.get(), expected);
  equal(states.length, 1);
});

test("api_11_an_old_answer_before_the_newer_one_gives_no_state", async () => {
  const [first, second] = [later(), later()];
  const { session, states } = store(first.answer, second.answer);
  const refreshed = session.refresh();
  first.resolve(json(signedIn("old")));
  await settled();
  deepEqual(session.get(), { status: "loading" });
  second.resolve(json(ANONYMOUS));
  await refreshed;
  deepEqual(states, [{ status: "anonymous" }]);
});

test("api_11_the_store_reads_the_session_again_after_a_sign_in", async () => {
  const { client, session, reads } = store(
    json(ANONYMOUS),
    json({ status: "complete", ...signedIn("ada") }),
    json(signedIn("ada")),
  );
  await settled();
  await client.credentials.signIn({ email: "a@b.c", password: "p" });
  await settled();
  equal(session.get().status, "signed_in");
  equal(reads(), 2);
});

test("api_11_the_store_reads_the_session_again_after_a_sign_out", async () => {
  const { client, session } = store(json(signedIn("ada")), empty(), json(ANONYMOUS));
  await settled();
  await client.kernel.signOut();
  await settled();
  deepEqual(session.get(), { status: "anonymous" });
});

test("api_11_the_store_reads_the_session_again_after_the_code_unauthenticated", async () => {
  // The second operation is anonymous. Thus its type does not have the code.
  for (const call of ["listDevices", "denySignIn"] as const) {
    const { client, session } = store(
      json(signedIn("ada")),
      problem("unauthenticated", 401),
      json(ANONYMOUS),
    );
    await settled();
    const result =
      call === "listDevices"
        ? await client.kernel.listDevices()
        : await client.kernel.denySignIn({ id: "c", token: "t" });
    notEqual(result.code, "ok");
    await settled();
    deepEqual(session.get(), { status: "anonymous" });
  }
});

test("api_11_the_store_reads_again_if_the_effect_of_the_operation_is_not_known", async () => {
  for (const answer of [new TypeError("failed"), new Response("<html>"), problem("internal", 500)]) {
    const { client, session } = store(json(signedIn("ada")), answer, json(ANONYMOUS));
    await settled();
    await client.kernel.signOut();
    await settled();
    deepEqual(session.get(), { status: "anonymous" });
  }
});

test("api_11_the_store_does_not_read_again_if_the_session_cannot_be_different", async () => {
  const { client, reads } = store(
    json(signedIn("ada")),
    json({ items: [] }),
    problem("invalid_credentials", 401),
  );
  await settled();
  await client.kernel.listDevices();
  await client.credentials.signIn({ email: "a@b.c", password: "wrong" });
  // The client does not send this request.
  await client.kernel.revokeSession({ id: ".." });
  await settled();
  equal(reads(), 1);
});

test("api_10_the_store_does_not_read_again_after_an_options_operation", async () => {
  const { client, reads } = store(json(signedIn("ada")), json({ nonce: "n" }), json({}));
  await settled();
  await client.oauthClient.idTokenOptions({ provider: "google" });
  await client.passkeys.signInOptions();
  await settled();
  equal(reads(), 1);
});

test("api_11_the_code_unauthenticated_does_not_make_an_endless_loop", async () => {
  const unauthenticated = () => problem("unauthenticated", 401);
  // The read itself gives the code. It must not start a new read.
  const own = store(unauthenticated());
  await settled();
  equal(own.session.get().status, "error");
  equal(own.reads(), 1);

  // A callback calls an operation that gives the code after each change.
  const answer = (sent: Sent) => (isRead(sent) ? json(ANONYMOUS) : unauthenticated());
  const { client, session, reads } = store(...Array.from({ length: 50 }, () => answer));
  session.subscribe(() => void client.kernel.listDevices());
  for (let turn = 0; turn < 20; turn += 1) {
    await settled();
  }
  equal(reads(), 2);
});

test("api_11_the_store_reads_the_session_after_the_application_saved_the_new_token", async () => {
  const answer = { status: "complete", session_token: "new" };
  const read = ({ headers }: Sent) =>
    json(headers.get("authorization") === "Bearer new" ? signedIn("ada") : ANONYMOUS);
  const { fetch } = fakeFetch(read, json(answer), read);
  let token = "old";
  const bearer = {
    token: () => token,
    saveToken: async (value: string) => {
      await settled();
      token = value;
    },
  };
  const client = createClient({ baseUrl, bearer, fetch });
  const session = createSessionStore(client);
  await settled();
  deepEqual(session.get(), { status: "anonymous" });
  await client.credentials.signIn({ email: "a@b.c", password: "p" });
  await settled();
  equal(session.get().status, "signed_in");
});

test("api_11_the_state_stays_signed_in_while_the_application_saves_a_replacement_token", async () => {
  let valid = "old";
  // The server knows only the last token.
  const server = ({ url, headers }: Sent) => {
    const isValid = headers.get("authorization") === `Bearer ${valid}`;
    if (url === "/auth/v1/session") {
      return json(isValid ? signedIn("ada") : ANONYMOUS);
    }
    if (url === "/auth/v1/password/change") {
      valid = "new";
      return json({ session_token: "new" });
    }
    return isValid ? json({ items: [] }) : problem("unauthenticated", 401);
  };
  const devices = later();
  const { fetch } = fakeFetch(server, devices.answer, server, server, server);
  let token = "old";
  const save = later();
  const bearer = {
    token: () => token,
    saveToken: async (value: string) => {
      await save.answer();
      token = value;
    },
  };
  const client = createClient({ baseUrl, bearer, fetch });
  const session = createSessionStore(client);
  const states: string[] = [];
  session.subscribe(({ status }) => states.push(status));
  await settled();
  // The client sends this request with the old token. Its answer comes during the save.
  const listed = client.kernel.listDevices();
  const changed = client.credentials.changePassword({ current_password: "a", new_password: "b" });
  await settled();
  devices.resolve(problem("unauthenticated", 401));
  equal((await listed).code, "unauthenticated");
  await settled();
  save.resolve(empty());
  equal((await changed).code, "ok");
  await settled();
  deepEqual(states, ["signed_in"]);
});

test("api_11_a_listener_gets_no_state_after_its_removal", async () => {
  const { session } = store(json(ANONYMOUS), json(signedIn("ada")));
  const calls: string[] = [];
  const removeA = session.subscribe(() => {
    calls.push("a");
    removeA();
    removeB();
  });
  const removeB = session.subscribe(() => calls.push("b"));
  session.subscribe(() => calls.push("c"));
  await settled();
  deepEqual(calls, ["a", "c"]);
  await session.refresh();
  deepEqual(calls, ["a", "c", "c"]);
});

test("api_11_the_same_function_can_subscribe_two_times", async () => {
  const { session } = store(json(ANONYMOUS), json(signedIn("ada")));
  let calls = 0;
  const listener = () => (calls += 1);
  const remove = session.subscribe(listener);
  session.subscribe(listener);
  await settled();
  equal(calls, 2);
  remove();
  remove();
  await session.refresh();
  equal(calls, 3);
});

test("api_11_a_listener_that_throws_does_not_stop_the_store", async () => {
  const original = globalThis.reportError;
  const reported: unknown[] = [];
  globalThis.reportError = (error) => reported.push(error);
  try {
    const { session } = store(json(ANONYMOUS), json(signedIn("ada")));
    const error = new Error("the listener failed");
    session.subscribe(() => {
      throw error;
    });
    const later: string[] = [];
    session.subscribe((state) => later.push(state.status));
    await settled();
    equal((await session.refresh()).status, "signed_in");
    deepEqual(later, ["anonymous", "signed_in"]);
    deepEqual(reported, [error, error]);
  } finally {
    globalThis.reportError = original;
  }
});
