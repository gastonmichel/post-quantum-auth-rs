import type { Problem } from "./generated.ts";
import { report } from "./listeners.ts";

/** An error. The member `code` tells which error it is (API-3). */
export type Failure<Code extends string> =
  | (Code extends string ? ProblemFailure<Code> : never)
  /** The server gave a code that the client does not know for this operation. `problem.code` has it. */
  | ProblemFailure<"unknown_error">
  /** The client got no answer. It does not know if the server did the operation. */
  | { code: "network_error" }
  /** The application stopped the call with its signal. */
  | { code: "aborted" }
  /** The answer is not an answer of pqauth, for example the HTML page of a proxy. */
  | { code: "invalid_response"; status: number }
  /** The client did not send the request. `reason` never contains a value of the input. */
  | { code: "request_not_sent"; reason: string };

/** An error with the problem document of the server (RFC 9457). */
export interface ProblemFailure<Code extends string> {
  code: Code;
  problem: Problem;
  /** The seconds of the header `Retry-After`, if the answer has it. */
  retryAfter?: number;
}

/** The result of a call. */
export type Result<Data, Code extends string> = { code: "ok"; data: Data } | Failure<Code>;

/** The options of one call. */
export interface CallOptions {
  /** Stops the call. The result is then `aborted`. */
  signal?: AbortSignal | undefined;
  /**
   * The member `binding` of a pending challenge, for a client with the bearer transport (API-7).
   * A browser has this secret in a cookie. Thus the cookie transport does not use this option.
   */
  challengeBinding?: string | null | undefined;
}

/** The description of an operation. The generated file contains one for each operation. */
export interface Operation<Code extends string> {
  readonly id: string;
  readonly method: string;
  readonly path: string;
  readonly query: readonly string[];
  readonly body: readonly string[] | null;
  readonly answer: "json" | "none" | "json_or_none";
  readonly codes: readonly Code[];
  /** The client sends `token_transport` (API-10). */
  readonly selectsTransport: boolean;
  /** The answer can have the token of a new session (API-4). */
  readonly issuesSession: boolean;
  readonly changesSession: boolean;
}

/** Sends the request of an operation and reads the answer. */
export type Send = <Data, Code extends string>(
  operation: Operation<Code>,
  input: object | undefined,
  options: CallOptions | undefined,
) => Promise<Result<Data, Code>>;

/** The functions of an application that uses the bearer transport (API-4). */
export interface BearerOptions {
  /** Gives the session token or the API key. The client calls it for each request. */
  token(): string | null | undefined | Promise<string | null | undefined>;
  /**
   * Gets each new session token. A sign-in gives one, and also a step-up and a password change.
   * The old token then stops. The client waits for this function before it gives the result.
   *
   * Each new request also waits for this function. Thus do not call the client in this function,
   * because that call waits for itself. Make sure that the function always completes.
   */
  saveToken(token: string): void | Promise<void>;
}

/** The options of the client. */
export interface ClientOptions {
  /** The URL of the mount point of pqauth, for example `https://app.example.com/auth` or `/auth`. */
  baseUrl: string;
  /** Selects the bearer transport. Without it, the browser sends its cookies. */
  bearer?: BearerOptions;
  /** The function that sends the requests. The default is the global `fetch`. */
  fetch?: typeof globalThis.fetch;
}

/** Makes the function that sends the requests. */
export function createSend(options: ClientOptions): Send {
  const { bearer } = options;
  if (/[?#]/.test(options.baseUrl)) {
    throw new TypeError("baseUrl cannot have a query or a fragment");
  }
  const base = options.baseUrl.replace(/\/+$/, "");
  const fetch: typeof globalThis.fetch =
    options.fetch ?? ((url, init) => globalThis.fetch(url, init));
  // The calls of `saveToken` that are in progress. These promises never reject.
  const saves = new Set<Promise<void>>();

  return async <Data, Code extends string>(
    operation: Operation<Code>,
    input: object | undefined,
    call: CallOptions | undefined,
  ): Promise<Result<Data, Code>> => {
    const signal = call?.signal;
    const init: RequestInit & { headers: Headers } = {
      method: operation.method,
      headers: new Headers(),
      credentials: bearer ? "omit" : "include",
      // No operation of the client answers with a redirect. A redirect could send the body and
      // the secrets to a different server.
      redirect: "manual",
    };
    let url: string;
    try {
      url = base + target(operation, input);
      if (operation.body) {
        init.headers.set("content-type", "application/json");
        init.body = body(operation, operation.body, input, bearer ? "body" : "cookie");
      }
    } catch {
      return { code: "request_not_sent", reason: "the input cannot go in the request" };
    }
    if (bearer) {
      // The old token stopped. Thus a new request waits until the application has the new token.
      while (saves.size > 0) {
        if (signal?.aborted) {
          return { code: "aborted" };
        }
        await untilAborted(Promise.all(saves), signal);
      }
      // The error of `Headers` contains the value. Thus no result contains that error.
      try {
        const token = await bearer.token();
        if (token) {
          init.headers.set("authorization", `Bearer ${token}`);
        }
        if (call?.challengeBinding) {
          init.headers.set("x-pqauth-challenge", call.challengeBinding);
        }
      } catch {
        return { code: "request_not_sent", reason: "the credential cannot go in the request" };
      }
    }
    if (signal) {
      if (signal.aborted) {
        return { code: "aborted" };
      }
      init.signal = signal;
    }
    let response: Response;
    let text: string;
    try {
      response = await fetch(url, init);
      text = await response.text();
    } catch {
      return { code: signal?.aborted ? "aborted" : "network_error" };
    }
    const result = read<Data, Code>(operation, response, text);
    if (bearer && operation.issuesSession && "data" in result) {
      const token = (result.data as { session_token?: unknown } | undefined)?.session_token;
      if (typeof token === "string") {
        const save = saveToken(bearer, token);
        saves.add(save);
        await save;
        saves.delete(save);
      }
    }
    return result;
  };
}

/** Gives a new token to the application. It never rejects. */
async function saveToken(bearer: BearerOptions, token: string): Promise<void> {
  try {
    await bearer.saveToken(token);
  } catch {
    // The result has the token. Thus the application does not lose the session. The error of the
    // application can contain the token. Thus the report does not have that error.
    report(new Error("saveToken failed"));
  }
}

/** Waits for `work`, or until `signal` stops the call. `work` must not reject. */
function untilAborted(work: Promise<unknown>, signal: AbortSignal | undefined): Promise<void> {
  return new Promise((resolve) => {
    const stop = () => {
      signal?.removeEventListener("abort", stop);
      resolve();
    };
    signal?.addEventListener("abort", stop);
    void work.then(stop);
  });
}

/** Gives the path and the query. It throws for a path parameter that can change the route. */
function target(operation: Operation<string>, input: object | undefined): string {
  const values = (input ?? {}) as Record<string, unknown>;
  const path = operation.path.replace(/\{(\w+)\}/g, (_, name: string) => {
    const value = values[name];
    // The parser of a URL removes the segments "." and "..", also in their encoded forms.
    if (typeof value !== "string" || ["", ".", ".."].includes(value)) {
      throw new TypeError("a path parameter is not valid");
    }
    return encodeURIComponent(value);
  });
  const query = operation.query
    .filter((name) => values[name] !== undefined && values[name] !== null)
    .map((name) => `${encodeURIComponent(name)}=${encodeURIComponent(String(values[name]))}`);
  return query.length > 0 ? `${path}?${query.join("&")}` : path;
}

/** Gives the JSON body with the body fields of the operation, and no other field of the input. */
function body(
  operation: Operation<string>,
  names: readonly string[],
  input: object | undefined,
  transport: "cookie" | "body",
): string {
  const values = (input ?? {}) as Record<string, unknown>;
  const fields = Object.fromEntries(names.map((name) => [name, values[name]]));
  // API-2: only a PATCH uses `null`. For the other methods, an absent value has no field.
  if (operation.method !== "PATCH") {
    for (const name of names.filter((name) => fields[name] === null)) {
      delete fields[name];
    }
  }
  if (operation.selectsTransport) {
    fields["token_transport"] = transport;
  }
  return JSON.stringify(fields);
}

/** Reads the answer of an operation. */
function read<Data, Code extends string>(
  operation: Operation<Code>,
  response: Response,
  text: string,
): Result<Data, Code> {
  const invalid = { code: "invalid_response", status: response.status } as const;
  if (response.status === 204) {
    return operation.answer === "json" ? invalid : { code: "ok", data: undefined as Data };
  }
  const value = object(text);
  const type = response.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase();
  if (response.ok) {
    return operation.answer !== "none" && type === "application/json" && value
      ? { code: "ok", data: value as Data }
      : invalid;
  }
  if (type !== "application/problem+json" || !value || !isProblem(value)) {
    return invalid;
  }
  const known = (operation.codes as readonly string[]).includes(value.code);
  const failure: ProblemFailure<string> = {
    code: known ? value.code : "unknown_error",
    problem: value,
  };
  const retryAfter = seconds(response.headers.get("retry-after"));
  if (retryAfter !== undefined) {
    failure.retryAfter = retryAfter;
  }
  return failure as Failure<Code>;
}

/** Parses a JSON object. Gives `undefined` for each other text. */
function object(text: string): object | undefined {
  try {
    const value: unknown = JSON.parse(text);
    return typeof value === "object" && value !== null && !Array.isArray(value) ? value : undefined;
  } catch {
    return undefined;
  }
}

/** Returns `true` for an object with the mandatory members of a problem document (API-3). */
function isProblem(value: object): value is Problem {
  const problem = value as Record<string, unknown>;
  return (
    typeof problem["status"] === "number" &&
    ["type", "title", "code", "request_id"].every((name) => typeof problem[name] === "string")
  );
}

/** Reads a number of seconds. pqauth does not send the other form of the header, a date. */
function seconds(header: string | null): number | undefined {
  const value = header !== null && /^\d+$/.test(header) ? Number(header) : undefined;
  return Number.isSafeInteger(value) ? value : undefined;
}
