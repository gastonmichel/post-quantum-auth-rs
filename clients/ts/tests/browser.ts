// A fake browser for the WebAuthn helpers (PKY-6). No test uses a real browser.

import type { PasskeyBrowser } from "../src/index.ts";

/** Gives the bytes of a list of numbers. */
export function bytes(...values: number[]): ArrayBuffer {
  return new Uint8Array(values).buffer;
}

/** A credential of a registration, as `navigator.credentials.create` gives it. */
export function attestation(more: object = {}): object {
  return {
    id: "AQID",
    rawId: bytes(1, 2, 3),
    type: "public-key",
    response: {
      clientDataJSON: bytes(4, 5),
      attestationObject: bytes(6, 7, 8, 9),
      getTransports: () => ["internal", "hybrid"],
    },
    getClientExtensionResults: () => ({ credProps: { rk: true } }),
    ...more,
  };
}

/** A credential of an assertion, as `navigator.credentials.get` gives it. */
export function assertion(userHandle: ArrayBuffer | null = bytes(16, 17)): object {
  return {
    id: "AQID",
    rawId: bytes(1, 2, 3),
    type: "public-key",
    response: {
      clientDataJSON: bytes(4, 5),
      authenticatorData: bytes(10, 11),
      signature: bytes(12, 13, 14),
      userHandle,
    },
    getClientExtensionResults: () => ({}),
  };
}

/** The JSON form of `assertion()`. */
export const ASSERTION_JSON = {
  id: "AQID",
  rawId: "AQID",
  type: "public-key",
  response: {
    clientDataJSON: "BAU",
    authenticatorData: "Cgs",
    signature: "DA0O",
    userHandle: "EBE",
  },
};

type Answer = object | null | Error | DOMException;

/**
 * Gives one answer for each call of `create` and `get`, and keeps the options of each call.
 * With `native`, the fake has the JSON helpers of the browser. Each helper marks its result.
 */
export function fakeBrowser(
  answer: Answer,
  { native = false, autofill }: { native?: boolean; autofill?: () => Promise<boolean> } = {},
): { browser: PasskeyBrowser; calls: { create: unknown[]; get: unknown[] } } {
  const calls = { create: [] as unknown[], get: [] as unknown[] };
  const give = async (): Promise<Credential | null> => {
    if (answer instanceof Error || answer instanceof DOMException) {
      throw answer;
    }
    return answer as Credential | null;
  };
  const helpers = native
    ? {
        parseCreationOptionsFromJSON: (json: unknown) => ({ parsed: "creation", json }),
        parseRequestOptionsFromJSON: (json: unknown) => ({ parsed: "request", json }),
      }
    : {};
  const browser = {
    credentials: {
      create: (options: unknown) => (calls.create.push(options), give()),
      get: (options: unknown) => (calls.get.push(options), give()),
    },
    PublicKeyCredential: {
      ...helpers,
      ...(autofill ? { isConditionalMediationAvailable: autofill } : {}),
    },
  } as unknown as PasskeyBrowser;
  return { browser, calls };
}

/**
 * A fake browser with a request that does not end until the signal stops it. Then the request
 * fails with `AbortError`, as in a real browser. `started` resolves when the client calls it.
 */
export function pendingBrowser(): {
  browser: PasskeyBrowser;
  calls: unknown[];
  started: Promise<void>;
} {
  const calls: unknown[] = [];
  let start = () => {};
  const started = new Promise<void>((resolve) => (start = resolve));
  const wait = (options: { signal?: AbortSignal }): Promise<Credential | null> => {
    calls.push(options);
    start();
    return new Promise((_, reject) => {
      options.signal?.addEventListener("abort", () => {
        reject(new DOMException("stopped", "AbortError"));
      });
    });
  };
  const browser = {
    credentials: { create: wait, get: wait },
    PublicKeyCredential: {},
  } as unknown as PasskeyBrowser;
  return { browser, calls, started };
}
