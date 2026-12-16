// A fake `fetch`. No test uses the network.

export interface Sent {
  url: string;
  init: RequestInit;
  headers: Headers;
  /** The parsed JSON body, or `undefined` for a request with no body. */
  body: unknown;
}

type Answer = Response | Error | ((sent: Sent) => Response | Promise<Response>);

/** Gives one answer for each request, in sequence, and keeps the requests. */
export function fakeFetch(...answers: Answer[]): { fetch: typeof fetch; sent: Sent[] } {
  const sent: Sent[] = [];
  const fake = async (url: unknown, init: RequestInit = {}): Promise<Response> => {
    const body = typeof init.body === "string" ? JSON.parse(init.body) : undefined;
    const request = { url: String(url), init, headers: new Headers(init.headers), body };
    sent.push(request);
    const answer = answers.shift();
    if (answer === undefined) {
      throw new Error("the test has no answer for this request");
    }
    if (answer instanceof Error) {
      throw answer;
    }
    return typeof answer === "function" ? answer(request) : answer;
  };
  return { fetch: fake as typeof fetch, sent };
}

/** A successful answer with a JSON body. */
export function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

/** An answer with no body. */
export function empty(status = 204): Response {
  return new Response(null, { status });
}

/** A problem document, as `pqauth-http` writes it (API-3). */
export function problemDocument(code: string, status: number, more: object = {}) {
  return {
    type: `https://app.example.com/problems/${code}`,
    title: "The title.",
    status,
    code,
    request_id: "req_1",
    ...more,
  };
}

/** An error answer with a problem document. */
export function problem(
  code: string,
  status: number,
  more: object = {},
  headers: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(problemDocument(code, status, more)), {
    status,
    headers: { "content-type": "application/problem+json", ...headers },
  });
}

/** Waits until all the promises that can continue now are complete. */
export function settled(): Promise<void> {
  return new Promise((resolve) => setImmediate(resolve));
}
