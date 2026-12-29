import { deepEqual, equal, throws } from "node:assert/strict";
import { test } from "node:test";

import { createClient } from "../src/index.ts";
import { empty, fakeFetch, json, problem, problemDocument, settled } from "./fake.ts";

const baseUrl = "https://app.example.com/auth";
const SECRET = "pqs_secret";
const signIn = { email: "ada@example.com", password: "correct horse" };

// The result.

test("api_11_a_2xx_answer_gives_ok_with_its_data", async () => {
  const data = { status: "accepted" };
  for (const status of [200, 202]) {
    const { fetch } = fakeFetch(json(data, status));
    const result = await createClient({ baseUrl, fetch }).credentials.signUp({ email: "a@b.c" });
    deepEqual(result, { code: "ok", data });
  }
});

test("api_11_a_204_answer_gives_ok_with_no_data", async () => {
  const { fetch } = fakeFetch(empty());
  const result = await createClient({ baseUrl, fetch }).kernel.signOut();
  deepEqual(result, { code: "ok", data: undefined });
});

test("api_11_an_operation_with_200_and_204_accepts_the_two_answers", async () => {
  const { fetch } = fakeFetch(json({ session_token: SECRET }), empty());
  const client = createClient({ baseUrl, fetch });
  const input = { current_password: "a", new_password: "b" };
  deepEqual(await client.credentials.changePassword(input), {
    code: "ok",
    data: { session_token: SECRET },
  });
  deepEqual(await client.credentials.changePassword(input), { code: "ok", data: undefined });
});

test("api_11_a_known_code_gives_the_code_and_the_problem_document", async () => {
  const more = { errors: [{ field: "email", code: "invalid" }], detail: "d" };
  const { fetch } = fakeFetch(problem("validation_failed", 422, more));
  const result = await createClient({ baseUrl, fetch }).credentials.signIn(signIn);
  deepEqual(result, {
    code: "validation_failed",
    problem: problemDocument("validation_failed", 422, more),
  });
});

test("api_11_an_unknown_code_becomes_unknown_error", async () => {
  // The second code exists, but this operation does not have it.
  for (const code of ["brand_new_code", "last_sign_in_method", "ok", "toString"]) {
    const { fetch } = fakeFetch(problem(code, 409));
    const result = await createClient({ baseUrl, fetch }).credentials.signIn(signIn);
    deepEqual(result, { code: "unknown_error", problem: problemDocument(code, 409) });
  }
});

test("api_11_a_network_failure_gives_network_error", async () => {
  const { fetch } = fakeFetch(new TypeError("fetch failed"));
  const result = await createClient({ baseUrl, fetch }).kernel.getSession();
  deepEqual(result, { code: "network_error" });
});

test("api_11_a_connection_that_stops_in_the_body_gives_network_error", async () => {
  const body = new ReadableStream({ start: (stream) => stream.error(new Error("reset")) });
  const { fetch } = fakeFetch(
    new Response(body, { headers: { "content-type": "application/json" } }),
  );
  const result = await createClient({ baseUrl, fetch }).kernel.getSession();
  deepEqual(result, { code: "network_error" });
});

test("api_11_an_abort_signal_stops_the_call_and_gives_aborted", async () => {
  const controller = new AbortController();
  const { fetch, sent } = fakeFetch(({ init }) => {
    return new Promise((_, reject) => {
      init.signal?.addEventListener("abort", () => reject(init.signal?.reason));
      controller.abort(new Error(SECRET));
    });
  });
  const client = createClient({ baseUrl, fetch });
  const { signal } = controller;
  deepEqual(await client.kernel.getSession({ signal }), { code: "aborted" });
  // The signal is aborted now. Thus the client sends no second request.
  deepEqual(await client.credentials.signIn(signIn, { signal }), { code: "aborted" });
  equal(sent.length, 1);
});

test("api_11_an_answer_that_is_not_a_pqauth_answer_gives_invalid_response", async () => {
  const html = (status: number) =>
    new Response("<html></html>", { status, headers: { "content-type": "text/html" } });
  const text = (body: string, type: string, status = 200) =>
    new Response(body, { status, headers: { "content-type": type } });
  const cases: [string, Response][] = [
    ["HTML with 200", html(200)],
    ["HTML with 502", html(502)],
    ["JSON with the type of HTML", text("{}", "text/html")],
    ["text that is not JSON", text("{", "application/json")],
    ["a JSON list", json([])],
    ["a JSON null", json(null)],
    ["no body where the operation has data", empty()],
    ["a different JSON error", json({ error: "bad_gateway" }, 502)],
    ["a problem with the type of JSON", json(problemDocument("internal", 500), 500)],
    ["a problem that is not JSON", text("{", "application/problem+json", 500)],
    ["a problem with no code", text('{"title":"a"}', "application/problem+json", 500)],
    ["a problem that is null", text("null", "application/problem+json", 500)],
    ["a redirect", new Response(null, { status: 302, headers: { location: "/login" } })],
  ];
  for (const [name, answer] of cases) {
    const { status } = answer;
    const { fetch } = fakeFetch(answer);
    const result = await createClient({ baseUrl, fetch }).kernel.getSession();
    deepEqual(result, { code: "invalid_response", status }, name);
  }
});

test("api_11_data_for_an_operation_with_no_data_gives_invalid_response", async () => {
  const { fetch } = fakeFetch(json({}));
  const result = await createClient({ baseUrl, fetch }).kernel.signOut();
  deepEqual(result, { code: "invalid_response", status: 200 });
});

test("api_11_retry_after_gives_the_seconds_to_wait", async () => {
  for (const [header, expected] of [
    ["60", 60],
    ["0", 0],
    ["Wed, 16 Dec 2026 00:00:00 GMT", undefined],
    ["-1", undefined],
    ["1.5", undefined],
    ["99999999999999999999", undefined],
  ] as const) {
    const { fetch } = fakeFetch(problem("rate_limited", 429, {}, { "retry-after": header }));
    const result = await createClient({ baseUrl, fetch }).kernel.getSession();
    equal(result.code, "rate_limited");
    equal("retryAfter" in result ? result.retryAfter : undefined, expected, header);
  }
});

// The request.

test("api_11_the_path_goes_after_the_mount_path_of_the_base_url", async () => {
  for (const [base, expected] of [
    ["https://app.example.com", "https://app.example.com/v1/session"],
    ["https://app.example.com/a/auth/", "https://app.example.com/a/auth/v1/session"],
    ["/auth", "/auth/v1/session"],
    ["", "/v1/session"],
  ] as const) {
    const { fetch, sent } = fakeFetch(json({ session: null }));
    await createClient({ baseUrl: base, fetch }).kernel.getSession();
    equal(sent[0]?.url, expected);
    equal(sent[0]?.init.method, "GET");
  }
});

test("api_11_a_base_url_with_a_query_or_a_fragment_is_an_error", () => {
  for (const base of ["https://app.example.com/?a=1", "/auth#a"]) {
    throws(() => createClient({ baseUrl: base }), /baseUrl/);
  }
});

test("api_11_the_client_encodes_each_path_parameter", async () => {
  for (const [id, expected] of [
    ["a/b", "a%2Fb"],
    ["../x?y#z", "..%2Fx%3Fy%23z"],
    ["%2e%2e", "%252e%252e"],
    ["é $&", "%C3%A9%20%24%26"],
    ["...", "..."],
  ] as const) {
    const { fetch, sent } = fakeFetch(empty());
    await createClient({ baseUrl, fetch }).kernel.revokeSession({ id });
    const url = `${baseUrl}/v1/sessions/${expected}`;
    equal(sent[0]?.url, url);
    // The URL parser of `fetch` does not change the route.
    equal(new URL(url).pathname, `/auth/v1/sessions/${expected}`);
  }
});

test("api_11_a_path_parameter_that_changes_the_route_is_not_sent", async () => {
  for (const id of ["", ".", "..", "\ud800", undefined, 1] as string[]) {
    const { fetch, sent } = fakeFetch();
    const result = await createClient({ baseUrl, fetch }).kernel.revokeSession({ id });
    deepEqual(result, {
      code: "request_not_sent",
      reason: "the input cannot go in the request",
    });
    equal(sent.length, 0);
  }
});

test("api_11_each_parameter_goes_to_its_place", async () => {
  const { fetch, sent } = fakeFetch(json({}));
  const input = { org: "acme", user: "u1", roles: ["owner"], extra: "no" };
  await createClient({ baseUrl, fetch }).organizations.changeMember(input);
  equal(sent[0]?.url, `${baseUrl}/v1/organizations/acme/members/u1`);
  equal(sent[0]?.init.method, "PATCH");
  equal(sent[0]?.headers.get("content-type"), "application/json");
  deepEqual(sent[0]?.body, { roles: ["owner"] });
});

test("api_11_the_client_encodes_each_query_value_and_omits_an_absent_value", async () => {
  const { fetch, sent } = fakeFetch(json({ items: [] }), json({ items: [] }));
  const client = createClient({ baseUrl, fetch });
  const input = { email: "a+b&c=d @é", banned: false, limit: 50, cursor: null };
  await client.admin.listUsers(input);
  const url = new URL(sent[0]?.url ?? "");
  equal(url.pathname, "/auth/v1/admin/users");
  deepEqual([...url.searchParams].sort(), [
    ["banned", "false"],
    ["email", "a+b&c=d @é"],
    ["limit", "50"],
  ]);
  equal(sent[0]?.init.body, undefined);
  equal(sent[0]?.headers.has("content-type"), false);
  await client.admin.listUsers();
  equal(sent[1]?.url, `${baseUrl}/v1/admin/users`);
});

test("api_2_a_body_keeps_null_and_omits_an_absent_value", async () => {
  const { fetch, sent } = fakeFetch(json({}));
  const input = { org: "acme", logo_url: null };
  await createClient({ baseUrl, fetch }).organizations.change(input);
  equal(sent[0]?.init.body, '{"logo_url":null}');
});

test("api_2_only_a_patch_sends_null", async () => {
  const { fetch, sent } = fakeFetch(json({ status: "accepted" }));
  // A JavaScript caller can give a value that the type does not permit.
  const input = { email: "a@b.c", name: null } as { email: string };
  await createClient({ baseUrl, fetch }).admin.createUser(input);
  equal(sent[0]?.init.body, '{"email":"a@b.c"}');
});

test("api_11_a_post_with_no_input_sends_an_empty_json_object", async () => {
  const { fetch, sent } = fakeFetch(json({}));
  await createClient({ baseUrl, fetch }).twoFactor.enrollTotp();
  equal(sent[0]?.init.body, "{}");
  equal(sent[0]?.headers.get("content-type"), "application/json");
});

test("api_11_the_client_does_not_follow_a_redirect", async () => {
  const { fetch, sent } = fakeFetch(json({ session: null }));
  await createClient({ baseUrl, fetch }).kernel.getSession();
  equal(sent[0]?.init.redirect, "manual");
});

test("api_11_the_client_uses_the_global_fetch_with_no_receiver_error", async () => {
  const original = globalThis.fetch;
  const { fetch, sent } = fakeFetch(json({ session: null }));
  globalThis.fetch = function (this: unknown, ...request: Parameters<typeof fetch>) {
    // A browser refuses a call of `fetch` on a different object.
    equal(this === undefined || this === globalThis, true);
    return fetch(...request);
  };
  try {
    equal((await createClient({ baseUrl }).kernel.getSession()).code, "ok");
  } finally {
    globalThis.fetch = original;
  }
  equal(sent.length, 1);
});

// The credentials.

test("api_4_the_cookie_transport_sends_the_cookies_and_no_token", async () => {
  const { fetch, sent } = fakeFetch(json({ status: "complete" }));
  // A JavaScript caller can give a field that the type does not have.
  const input = { ...signIn, token_transport: "body" };
  const client = createClient({ baseUrl, fetch });
  await client.credentials.signIn(input, { challengeBinding: SECRET });
  equal(sent[0]?.init.credentials, "include");
  equal(sent[0]?.headers.has("authorization"), false);
  equal(sent[0]?.headers.has("x-pqauth-challenge"), false);
  deepEqual(sent[0]?.body, { ...signIn, token_transport: "cookie" });
});

test("api_4_the_bearer_transport_sends_the_token_of_the_application_and_no_cookie", async () => {
  const { fetch, sent } = fakeFetch(json({ session: null }), json({ session: null }));
  let token: string | undefined = SECRET;
  const bearer = { token: async () => token, saveToken: () => {} };
  const client = createClient({ baseUrl, bearer, fetch });
  await client.kernel.getSession();
  equal(sent[0]?.headers.get("authorization"), `Bearer ${SECRET}`);
  equal(sent[0]?.init.credentials, "omit");
  token = undefined;
  await client.kernel.getSession();
  equal(sent[1]?.headers.has("authorization"), false);
});

test("api_4_the_bearer_transport_asks_for_the_token_in_the_body_and_saves_it", async () => {
  const answer = { status: "complete", session_token: SECRET };
  const { fetch, sent } = fakeFetch(json(answer), json({ status: "challenge_required" }));
  const saved: string[] = [];
  let complete = false;
  const bearer = {
    token: () => null,
    saveToken: async (token: string) => {
      saved.push(token);
      await Promise.resolve();
      complete = true;
    },
  };
  const client = createClient({ baseUrl, bearer, fetch });
  deepEqual(await client.credentials.signIn(signIn), { code: "ok", data: answer });
  equal(complete, true);
  await client.credentials.signIn(signIn);
  deepEqual(sent[0]?.body, { ...signIn, token_transport: "body" });
  deepEqual(saved, [SECRET]);
});

test("api_10_api_4_an_options_operation_sends_the_transport_and_saves_no_token", async () => {
  for (const bearer of [undefined, { token: () => null, saveToken: () => {} }]) {
    const answer = { nonce: "n", session_token: SECRET };
    const { fetch, sent } = fakeFetch(json(answer), json(answer));
    const saved: string[] = [];
    const transport = bearer && { ...bearer, saveToken: (token: string) => void saved.push(token) };
    const client = createClient({ baseUrl, fetch, ...(transport ? { bearer: transport } : {}) });
    await client.oauthClient.idTokenOptions({ provider: "google" });
    await client.passkeys.signInOptions();
    const expected = bearer ? "body" : "cookie";
    deepEqual(sent[0]?.body, { token_transport: expected });
    deepEqual(sent[1]?.body, { token_transport: expected });
    deepEqual(saved, []);
  }
});

test("api_11_a_failure_to_save_the_token_keeps_the_result", async () => {
  const answer = { status: "complete", session_token: SECRET };
  const { fetch } = fakeFetch(json(answer));
  const bearer = {
    token: () => null,
    saveToken: () => {
      throw new Error("the storage is full");
    },
  };
  const result = await createClient({ baseUrl, bearer, fetch }).credentials.signIn(signIn);
  deepEqual(result, { code: "ok", data: answer });
});

test("api_11_the_report_of_a_failure_to_save_the_token_does_not_contain_the_token", async () => {
  const original = globalThis.reportError;
  const reported: unknown[] = [];
  globalThis.reportError = (error) => reported.push(error);
  try {
    const { fetch } = fakeFetch(json({ status: "complete", session_token: SECRET }));
    const bearer = {
      token: () => null,
      saveToken: (token: string) => {
        throw new Error(`the storage refused ${token}`, { cause: token });
      },
    };
    await createClient({ baseUrl, bearer, fetch }).credentials.signIn(signIn);
  } finally {
    globalThis.reportError = original;
  }
  equal(reported.length, 1);
  const error = reported[0] as Error;
  equal(error.message, "saveToken failed");
  equal(error.cause, undefined);
  equal(error.stack?.includes(SECRET), false);
});

/** A bearer transport with a `saveToken` that the test completes. The first token is `old`. */
function slowSave() {
  let token = "old";
  let finish: (error?: Error) => void = () => {};
  const saveToken = async (value: string) => {
    await new Promise<void>((resolve, reject) => {
      finish = (error) => (error ? reject(error) : resolve());
    });
    token = value;
  };
  return { bearer: { token: () => token, saveToken }, finish: (error?: Error) => finish(error) };
}

const rotated = () => json({ session_token: "new" });
const change = { current_password: "a", new_password: "b" };

test("api_4_api_11_a_new_request_waits_for_the_save_of_the_new_token", async () => {
  const { bearer, finish } = slowSave();
  const { fetch, sent } = fakeFetch(rotated(), json({ items: [] }));
  const client = createClient({ baseUrl, bearer, fetch });
  const changed = client.credentials.changePassword(change);
  await settled();
  const devices = client.kernel.listDevices();
  await settled();
  equal(sent.length, 1);
  finish();
  equal((await devices).code, "ok");
  equal((await changed).code, "ok");
  equal(sent[1]?.headers.get("authorization"), "Bearer new");
});

test("api_11_an_abort_signal_stops_a_request_that_waits_for_a_save", async () => {
  const { bearer, finish } = slowSave();
  const { fetch, sent } = fakeFetch(rotated());
  const client = createClient({ baseUrl, bearer, fetch });
  const changed = client.credentials.changePassword(change);
  await settled();
  const controller = new AbortController();
  let code: string | undefined;
  const devices = client.kernel.listDevices({ signal: controller.signal });
  const stopped = devices.then((result) => (code = result.code));
  await settled();
  equal(code, undefined);
  controller.abort();
  await settled();
  // The save is not complete, but the result is here.
  equal(code, "aborted");
  finish();
  await Promise.all([changed, stopped]);
  equal(sent.length, 1);
});

test("api_11_a_save_that_fails_does_not_stop_the_requests_after_it", async () => {
  const { bearer, finish } = slowSave();
  const { fetch, sent } = fakeFetch(rotated(), json({ items: [] }), json({ items: [] }));
  const client = createClient({ baseUrl, bearer, fetch });
  const changed = client.credentials.changePassword(change);
  await settled();
  const waiting = client.kernel.listDevices();
  finish(new Error("the storage is full"));
  equal((await changed).code, "ok");
  equal((await waiting).code, "ok");
  equal((await client.kernel.listDevices()).code, "ok");
  equal(sent.length, 3);
});

test("api_11_the_client_does_not_put_the_requests_in_a_sequence", async () => {
  const { bearer } = slowSave();
  const { fetch, sent } = fakeFetch(
    () => new Promise(() => {}),
    json({ items: [] }),
  );
  const client = createClient({ baseUrl, bearer, fetch });
  // The answer of this call did not arrive. Thus no save is in progress.
  void client.credentials.changePassword(change);
  equal((await client.kernel.listDevices()).code, "ok");
  equal(sent.length, 2);
});

test("api_7_the_bearer_transport_sends_the_binding_of_a_challenge", async () => {
  const { fetch, sent } = fakeFetch(json({ status: "complete" }));
  const bearer = { token: () => null, saveToken: () => {} };
  const input = { id: "0193a5e4", method: "totp", token: "123456" };
  const client = createClient({ baseUrl, bearer, fetch });
  await client.kernel.verifyChallenge(input, { challengeBinding: "pqc_binding" });
  equal(sent[0]?.headers.get("x-pqauth-challenge"), "pqc_binding");
  equal(sent[0]?.url, `${baseUrl}/v1/challenges/0193a5e4/verify`);
  deepEqual(sent[0]?.body, { method: "totp", token: "123456", token_transport: "body" });
});

test("api_11_no_error_contains_a_token", async () => {
  const leak = new Error(`Headers.append: "Bearer ${SECRET}" is an invalid header value.`);
  const html = new Response(SECRET, { headers: { "content-type": "text/html" } });
  const give = (token: string) => ({ token: () => token, saveToken: () => {} });
  const failing = {
    token: () => {
      throw leak;
    },
    saveToken: () => {},
  };
  for (const [bearer, answer, code] of [
    [give(SECRET), leak, "network_error"],
    [give(SECRET), html, "invalid_response"],
    [give(SECRET), problem("internal", 500), "internal"],
    // A token with a line end is not a header value. The error of `Headers` contains the value.
    [give(`${SECRET}\nx`), undefined, "request_not_sent"],
    [failing, undefined, "request_not_sent"],
  ] as const) {
    const { fetch, sent } = fakeFetch(...(answer ? [answer] : []));
    const client = createClient({ baseUrl, bearer, fetch });
    const result = await client.kernel.getSession({ challengeBinding: `${SECRET}b` });
    equal(result.code, code);
    equal(JSON.stringify(result).includes(SECRET), false, JSON.stringify(result));
    equal(sent.length, answer ? 1 : 0);
  }
});

test("api_7_ses_5_the_code_of_a_factor_goes_in_the_body", async () => {
  const { fetch, sent } = fakeFetch(json({ status: "complete" }), json({ status: "complete" }));
  const client = createClient({ baseUrl, fetch });
  const answer = { method: "totp", code: "123456" };
  await client.kernel.verifyChallenge({ id: "c1", ...answer });
  await client.kernel.reauthenticate(answer);
  deepEqual(sent[0]?.body, { ...answer, token_transport: "cookie" });
  deepEqual(sent[1]?.body, { ...answer, token_transport: "cookie" });
});

test("pky_12_api_7_the_assertion_of_a_passkey_goes_in_the_body", async () => {
  const { fetch, sent } = fakeFetch(json({ status: "complete" }), json({ status: "complete" }));
  const client = createClient({ baseUrl, fetch });
  const credential = {
    id: "Y3JlZA",
    rawId: "Y3JlZA",
    type: "public-key",
    response: { clientDataJSON: "e30", authenticatorData: "AAAA", signature: "c2ln" },
  };
  const answer = { method: "passkey", credential };
  await client.kernel.verifyChallenge({ id: "c1", ...answer });
  await client.kernel.reauthenticate(answer);
  deepEqual(sent[0]?.body, { ...answer, token_transport: "cookie" });
  deepEqual(sent[1]?.body, { ...answer, token_transport: "cookie" });
});

test("pwl_2_api_7_a_bearer_client_completes_an_email_sign_in_with_the_binding", async () => {
  const sent202 = { status: "sent", challenge_id: "0193a5e4", expires_at: "t", binding: "pqc_b" };
  const complete = { status: "complete", session_token: SECRET };
  const { fetch, sent } = fakeFetch(json(sent202, 202), json(complete));
  const saved: string[] = [];
  const bearer = { token: () => null, saveToken: (token: string) => void saved.push(token) };
  const client = createClient({ baseUrl, bearer, fetch });
  const request = await client.passwordless.requestEmailSignIn({ email: "ada@example.com" });
  deepEqual(sent[0]?.body, { email: "ada@example.com", token_transport: "body" });
  const binding = request.code === "ok" ? request.data.binding : null;
  equal(binding, "pqc_b");
  const input = { challenge_id: "0193a5e4", code: "123456" };
  const result = await client.passwordless.completeEmailSignIn(input, {
    challengeBinding: binding,
  });
  equal(sent[1]?.headers.get("x-pqauth-challenge"), "pqc_b");
  deepEqual(sent[1]?.body, { ...input, token_transport: "body" });
  deepEqual(result, { code: "ok", data: complete });
  deepEqual(saved, [SECRET]);
});

test("api_10_each_anonymous_operation_that_reads_the_transport_sends_it", async () => {
  for (const bearer of [undefined, { token: () => null, saveToken: () => {} }]) {
    const answers = Array.from({ length: 6 }, () => json({ status: "verification_required" }));
    const { fetch, sent } = fakeFetch(...answers);
    const client = createClient({ baseUrl, fetch, ...(bearer ? { bearer } : {}) });
    const token = "pqc_t";
    await client.passwordless.requestEmailSignIn({ email: "ada@example.com" });
    await client.credentials.signUp({ email: "ada@example.com" });
    await client.credentials.verifyEmail({ token });
    await client.credentials.resetPassword({ token, password: "correct horse" });
    await client.passkeys.signUpVerify({ token, credential: {} as never });
    await client.oauthClient.startSignIn({ provider: "github", redirect_to: "/", error_redirect_to: "/" });
    const expected = bearer ? "body" : "cookie";
    for (const request of sent) {
      equal((request.body as { token_transport?: string }).token_transport, expected, request.url);
    }
    equal(sent.length, 6);
  }
});
