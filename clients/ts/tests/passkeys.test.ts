import { deepEqual, equal } from "node:assert/strict";
import { test } from "node:test";

import {
  answerChallengeWithPasskey,
  type Client,
  createClient,
  isPasskeyAutofillSupported,
  type PasskeyCallOptions,
  isPasskeySupported,
  registerPasskey,
  signInWithPasskey,
  stepUpWithPasskey,
} from "../src/index.ts";
import {
  ASSERTION_JSON,
  assertion,
  attestation,
  fakeBrowser,
  pendingBrowser,
} from "./browser.ts";
import { fakeFetch, json, problem, problemDocument } from "./fake.ts";

const baseUrl = "/auth";

/** The creation options of the server (PKY-9). */
const CREATION = {
  attestation: "none",
  authenticatorSelection: {
    requireResidentKey: true,
    residentKey: "required",
    userVerification: "preferred",
  },
  challenge: "AAEC",
  excludeCredentials: [{ id: "BQY", transports: ["usb"], type: "public-key" }],
  extensions: { credProps: true },
  pubKeyCredParams: [{ alg: -49, type: "public-key" }],
  rp: { id: "app.example.com", name: "App" },
  timeout: 300000,
  user: { displayName: "Ada", id: "EBE", name: "ada@example.com" },
};

/** The answer of the server for a stored passkey. */
const PASSKEY = {
  algorithm: -49,
  backed_up: false,
  backup_eligible: false,
  created_at: "2026-12-24T00:00:00Z",
  id: "pk_1",
  name: "Laptop",
  strength: "post_quantum",
};

test("pky_6_a_registration_uses_the_json_helpers_of_the_browser", async () => {
  const { fetch, sent } = fakeFetch(json(CREATION), json(PASSKEY));
  const client = createClient({ baseUrl, fetch });
  const credential = { id: "AQID", rawId: "AQID", type: "public-key", response: {} };
  const { browser, calls } = fakeBrowser(attestation({ toJSON: () => credential }), {
    native: true,
  });

  const result = await registerPasskey(client, { name: "Laptop" }, { browser });

  deepEqual(result, { code: "ok", data: PASSKEY });
  equal(sent[0]?.url, "/auth/v1/passkeys/registration/options");
  deepEqual(calls.create, [{ publicKey: { parsed: "creation", json: CREATION } }]);
  equal(sent[1]?.url, "/auth/v1/passkeys/registration/verify");
  deepEqual(sent[1]?.body, { credential, name: "Laptop" });
});

test("pky_6_without_the_helpers_the_client_converts_a_registration", async () => {
  const { fetch, sent } = fakeFetch(json(CREATION), json(PASSKEY));
  const client = createClient({ baseUrl, fetch });
  const { browser, calls } = fakeBrowser(attestation());

  const result = await registerPasskey(client, {}, { browser });

  equal(result.code, "ok");
  const { challenge, user, excludeCredentials, ...rest } = CREATION;
  deepEqual(calls.create, [
    {
      publicKey: {
        ...rest,
        challenge: new Uint8Array([0, 1, 2]),
        user: { ...user, id: new Uint8Array([16, 17]) },
        excludeCredentials: [
          { id: new Uint8Array([5, 6]), transports: ["usb"], type: "public-key" },
        ],
      },
    },
  ]);
  deepEqual(sent[1]?.body, {
    credential: {
      id: "AQID",
      rawId: "AQID",
      type: "public-key",
      response: {
        clientDataJSON: "BAU",
        attestationObject: "BgcICQ",
        transports: ["internal", "hybrid"],
      },
      clientExtensionResults: { credProps: { rk: true } },
    },
  });
});

/** The request options of the server (PKY-10, PKY-12). */
const REQUEST = {
  allowCredentials: [{ id: "BQY", transports: ["internal"], type: "public-key" }],
  challenge: "AAEC",
  rpId: "app.example.com",
  timeout: 300000,
  userVerification: "preferred",
};

/** A sign-in that is complete. */
const SIGNED_IN = { status: "complete", user: { id: "u_1", email_verified: true } };

test("pky_6_pky_10_a_sign_in_uses_the_json_helpers_of_the_browser", async () => {
  const { fetch, sent } = fakeFetch(json(REQUEST), json(SIGNED_IN));
  const client = createClient({ baseUrl, fetch });
  const credential = { ...ASSERTION_JSON, clientExtensionResults: {} };
  const { browser, calls } = fakeBrowser({ ...assertion(), toJSON: () => credential }, {
    native: true,
  });

  const result = await signInWithPasskey(client, {}, { browser });

  deepEqual(result, { code: "ok", data: SIGNED_IN });
  equal(sent[0]?.url, "/auth/v1/sign-in/passkey/options");
  deepEqual(calls.get, [{ publicKey: { parsed: "request", json: REQUEST } }]);
  equal(sent[1]?.url, "/auth/v1/sign-in/passkey/verify");
  deepEqual(sent[1]?.body, { credential, token_transport: "cookie" });
});

test("pky_6_without_the_helpers_the_client_converts_an_assertion", async () => {
  const { fetch, sent } = fakeFetch(json(REQUEST), json(SIGNED_IN));
  const client = createClient({ baseUrl, fetch });
  const { browser, calls } = fakeBrowser(assertion());

  equal((await signInWithPasskey(client, {}, { browser })).code, "ok");

  deepEqual(calls.get, [
    {
      publicKey: {
        ...REQUEST,
        challenge: new Uint8Array([0, 1, 2]),
        allowCredentials: [
          { id: new Uint8Array([5, 6]), transports: ["internal"], type: "public-key" },
        ],
      },
    },
  ]);
  deepEqual(sent[1]?.body, { credential: ASSERTION_JSON, token_transport: "cookie" });
});

test("pky_6_pky_12_an_assertion_without_a_user_handle_has_no_member_user_handle", async () => {
  const { userHandle: _, ...response } = ASSERTION_JSON.response;
  for (const native of [false, true]) {
    const { fetch, sent } = fakeFetch(json(REQUEST), json(SIGNED_IN));
    const client = createClient({ baseUrl, fetch });
    const json_ = { ...ASSERTION_JSON, response: { ...response, userHandle: null } };
    const credential = native ? { ...assertion(null), toJSON: () => json_ } : assertion(null);
    const { browser } = fakeBrowser(credential);

    await signInWithPasskey(client, {}, { browser });

    deepEqual(sent[1]?.body, {
      credential: { ...ASSERTION_JSON, response },
      token_transport: "cookie",
    });
  }
});

test("pky_10_a_sign_in_can_use_the_autofill_of_the_browser_and_remember_me", async () => {
  const { fetch, sent } = fakeFetch(json(REQUEST), json(SIGNED_IN));
  const client = createClient({ baseUrl, fetch });
  const { browser, calls } = fakeBrowser(assertion(), { native: true });
  const { signal } = new AbortController();

  await signInWithPasskey(
    client,
    { mediation: "conditional", remember_me: true },
    { browser, signal },
  );

  deepEqual(calls.get, [
    { publicKey: { parsed: "request", json: REQUEST }, mediation: "conditional", signal },
  ]);
  equal(sent[0]?.init.signal, signal);
  deepEqual(sent[1]?.body, {
    credential: ASSERTION_JSON,
    remember_me: true,
    token_transport: "cookie",
  });
});

test("pky_12_a_passkey_answers_the_second_factor_of_a_pending_sign_in", async () => {
  const { fetch, sent } = fakeFetch(json(REQUEST), json(SIGNED_IN));
  const bearer = { token: () => undefined, saveToken: () => {} };
  const client = createClient({ baseUrl, bearer, fetch });
  const { browser } = fakeBrowser(assertion());

  const result = await answerChallengeWithPasskey(
    client,
    { id: "ch_1", trust_device: true },
    { browser, challengeBinding: "secret" },
  );

  deepEqual(result, { code: "ok", data: SIGNED_IN });
  equal(sent[0]?.url, "/auth/v1/challenges/ch_1/passkey-options");
  equal(sent[0]?.headers.get("x-pqauth-challenge"), "secret");
  equal(sent[1]?.url, "/auth/v1/challenges/ch_1/verify");
  equal(sent[1]?.headers.get("x-pqauth-challenge"), "secret");
  deepEqual(sent[1]?.body, {
    method: "passkey",
    credential: ASSERTION_JSON,
    trust_device: true,
    token_transport: "body",
  });
});

test("pky_12_a_passkey_does_a_step_up", async () => {
  const session = { session: { id: "s_1", expires_at: "2026-12-25T00:00:00Z", assurance: 2 } };
  const { fetch, sent } = fakeFetch(json(REQUEST), json(session));
  const client = createClient({ baseUrl, fetch });
  const { browser } = fakeBrowser(assertion());

  const result = await stepUpWithPasskey(client, { browser });

  deepEqual(result, { code: "ok", data: session });
  equal(sent[0]?.url, "/auth/v1/reauthenticate/passkey/options");
  equal(sent[1]?.url, "/auth/v1/reauthenticate");
  deepEqual(sent[1]?.body, {
    method: "passkey",
    credential: ASSERTION_JSON,
    token_transport: "cookie",
  });
});

type Run = (client: Client, call: PasskeyCallOptions) => Promise<object>;

/** The four ceremonies, each one with the options of its options route. */
const CEREMONIES: [object, Run][] = [
  [CREATION, (client, call) => registerPasskey(client, {}, call)],
  [REQUEST, (client, call) => signInWithPasskey(client, {}, call)],
  [REQUEST, (client, call) => answerChallengeWithPasskey(client, { id: "ch_1" }, call)],
  [REQUEST, (client, call) => stepUpWithPasskey(client, call)],
];

/** Calls each of the four ceremonies with the browser of `answer`. */
async function ceremonies(answer: Parameters<typeof fakeBrowser>[0], signal?: AbortSignal) {
  const results = [];
  for (const [options, run] of CEREMONIES) {
    const { fetch, sent } = fakeFetch(json(options));
    const { browser } = fakeBrowser(answer);
    const result = await run(createClient({ baseUrl, fetch }), {
      browser,
      ...(signal ? { signal } : {}),
    });
    results.push({ result, requests: sent.length });
  }
  return results;
}

test("pky_6_an_error_of_the_browser_is_not_an_api_error", async () => {
  const cases = [
    [new DOMException("canceled", "NotAllowedError"), "canceled"],
    [new DOMException("no algorithm", "NotSupportedError"), "not_supported"],
    [new DOMException("bad origin", "SecurityError"), "unknown"],
    [new TypeError("something new"), "unknown"],
  ] as const;
  for (const [error, reason] of cases) {
    for (const { result, requests } of await ceremonies(error)) {
      deepEqual(result, { code: "browser_error", reason, error }, error.name);
      equal("error" in result && result.error, error, "the error is the same object");
      // The client sends nothing to the verify route.
      equal(requests, 1);
    }
  }
});

test("pky_9_an_authenticator_with_a_passkey_of_the_user_is_already_registered", async () => {
  const error = new DOMException("excluded", "InvalidStateError");
  const [registration, signIn] = await ceremonies(error);
  deepEqual(registration?.result, { code: "browser_error", reason: "already_registered", error });
  // For an assertion, this error has no special meaning.
  deepEqual(signIn?.result, { code: "browser_error", reason: "unknown", error });
});

test("pky_6_a_browser_that_gives_no_credential_gives_an_unknown_error", async () => {
  for (const { result } of await ceremonies(null)) {
    deepEqual(result, { code: "browser_error", reason: "unknown" });
  }
});

test("pky_6_a_signal_stops_the_ceremony_in_the_browser", async () => {
  const controller = new AbortController();
  controller.abort();
  const error = new DOMException("stopped", "AbortError");
  for (const { result } of await ceremonies(error, controller.signal)) {
    deepEqual(result, { code: "aborted" });
  }
  const { fetch } = fakeFetch(json(CREATION));
  const { browser, calls } = fakeBrowser(error);
  const signal = new AbortController().signal;
  await registerPasskey(createClient({ baseUrl, fetch }), {}, { browser, signal });
  equal((calls.create[0] as { signal?: unknown }).signal, signal);
});

test("pky_6_a_signal_stops_a_pending_request_of_the_browser", async () => {
  const cases: [string, object, Run][] = [
    ["create", CREATION, (client, call) => registerPasskey(client, {}, call)],
    ["get", REQUEST, (client, call) => signInWithPasskey(client, {}, call)],
    [
      "get conditional",
      REQUEST,
      (client, call) => signInWithPasskey(client, { mediation: "conditional" }, call),
    ],
  ];
  for (const [name, options, run] of cases) {
    const { fetch, sent } = fakeFetch(json(options));
    const { browser, calls, started } = pendingBrowser();
    const controller = new AbortController();
    const pending = run(createClient({ baseUrl, fetch }), {
      browser,
      signal: controller.signal,
    });
    await started;
    controller.abort();

    deepEqual(await pending, { code: "aborted" }, name);
    equal(calls.length, 1, name);
    // The client sends nothing to the verify route.
    equal(sent.length, 1, name);
  }
});

test("pky_6_a_text_that_is_not_base64url_is_an_error", async () => {
  for (const challenge of ["AA+C", "AA/C", "AAEC=", "AAECA", "AA EC"]) {
    for (const [options, run] of [
      [{ ...CREATION, challenge }, registerPasskey],
      [{ ...REQUEST, challenge }, signInWithPasskey],
    ] as const) {
      const { fetch } = fakeFetch(json(options));
      const { browser, calls } = fakeBrowser(assertion());
      const result = await run(createClient({ baseUrl, fetch }), {}, { browser });
      deepEqual(result, { code: "invalid_response", status: 200 }, challenge);
      equal(calls.create.length + calls.get.length, 0);
    }
  }
});

test("pky_6_a_text_with_bits_after_the_last_byte_is_an_error", async () => {
  // Each text has bits that are not zero after the last byte. "AA" and "AAA" are correct.
  for (const challenge of ["AB", "AAB", "AAAAAB"]) {
    for (const [options, run] of [
      [{ ...CREATION, challenge }, registerPasskey],
      [{ ...REQUEST, challenge }, signInWithPasskey],
    ] as const) {
      const { fetch } = fakeFetch(json(options));
      const { browser, calls } = fakeBrowser(assertion());
      const result = await run(createClient({ baseUrl, fetch }), {}, { browser });
      deepEqual(result, { code: "invalid_response", status: 200 }, challenge);
      equal(calls.create.length + calls.get.length, 0);
    }
  }
});

test("pky_6_an_api_error_comes_back_without_a_change", async () => {
  const { fetch } = fakeFetch(problem("reauthentication_required", 403, { methods: ["passkey"] }));
  const { browser, calls } = fakeBrowser(attestation());
  const result = await registerPasskey(createClient({ baseUrl, fetch }), {}, { browser });
  deepEqual(result, {
    code: "reauthentication_required",
    problem: problemDocument("reauthentication_required", 403, { methods: ["passkey"] }),
  });
  equal(calls.create.length, 0);

  const second = fakeFetch(json(REQUEST), problem("invalid_credentials", 401));
  const signIn = await signInWithPasskey(
    createClient({ baseUrl, fetch: second.fetch }),
    {},
    { browser: fakeBrowser(assertion()).browser },
  );
  deepEqual(signIn, {
    code: "invalid_credentials",
    problem: problemDocument("invalid_credentials", 401),
  });
});

test("pky_6_a_browser_without_webauthn_sends_no_request", async () => {
  const browsers = [{}, { credentials: undefined, PublicKeyCredential: undefined }, {
    credentials: fakeBrowser(null).browser.credentials,
  }];
  for (const browser of browsers) {
    equal(isPasskeySupported(browser), false);
    equal(await isPasskeyAutofillSupported(browser), false);
    const { fetch, sent } = fakeFetch();
    const client = createClient({ baseUrl, fetch });
    deepEqual(await registerPasskey(client, {}, { browser }), {
      code: "browser_error",
      reason: "not_supported",
    });
    deepEqual(await signInWithPasskey(client, {}, { browser }), {
      code: "browser_error",
      reason: "not_supported",
    });
    deepEqual(await answerChallengeWithPasskey(client, { id: "ch_1" }, { browser }), {
      code: "browser_error",
      reason: "not_supported",
    });
    deepEqual(await stepUpWithPasskey(client, { browser }), {
      code: "browser_error",
      reason: "not_supported",
    });
    equal(sent.length, 0);
  }
});

test("pky_6_the_client_tells_if_the_browser_supports_passkeys_and_the_autofill", async () => {
  equal(isPasskeySupported(fakeBrowser(null).browser), true);
  equal(await isPasskeyAutofillSupported(fakeBrowser(null).browser), false);
  const yes = fakeBrowser(null, { autofill: async () => true }).browser;
  equal(await isPasskeyAutofillSupported(yes), true);
  const no = fakeBrowser(null, { autofill: async () => false }).browser;
  equal(await isPasskeyAutofillSupported(no), false);
  const fails = fakeBrowser(null, {
    autofill: async () => {
      throw new Error("failed");
    },
  }).browser;
  equal(await isPasskeyAutofillSupported(fails), false);
});
