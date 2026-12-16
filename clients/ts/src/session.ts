import type { Client } from "./client.ts";
import type { CurrentSession, KernelGetSessionCode, SessionView, UserView } from "./generated.ts";
import { createListeners } from "./listeners.ts";
import type { Failure, Result } from "./transport.ts";

/** The state of the session in this client. */
export type SessionState =
  /** The first read is not complete. */
  | { status: "loading" }
  | { status: "anonymous" }
  | {
      status: "signed_in";
      session: SessionView;
      user: UserView;
      /** The preferred organization of the session (ORG-2). */
      preferred_organization_id?: string;
    }
  /** The last read failed. Thus the client does not know the session. */
  | { status: "error"; error: Failure<KernelGetSessionCode> };

/** Holds the state of the session, and tells the application when it changes. */
export interface SessionStore {
  /** Gives the state now. It is the same object until the state changes. */
  get(): SessionState;
  /** Calls `listener` after each change of the state. The result removes the listener. */
  subscribe(listener: (state: SessionState) => void): () => void;
  /** Reads the session from the server again and gives the new state. It never rejects. */
  refresh(): Promise<SessionState>;
}

/** Makes a session store and starts the first read. */
export function createSessionStore(client: Client): SessionStore {
  const listeners = createListeners<SessionState>();
  let state: SessionState = { status: "loading" };
  // Only the answer of the last read that started can change the state.
  let last: Promise<SessionState>;
  let reads = 0;

  const refresh = (): Promise<SessionState> => {
    reads += 1;
    const read = reads;
    last = client.kernel.getSession().then((result) => {
      if (read !== reads) {
        return last;
      }
      const next = stateOf(result);
      if (!isSame(state, next)) {
        state = next;
        listeners.call(state);
      }
      return state;
    });
    return last;
  };

  client.onResult(({ operation, changesSession, result }) => {
    // The read of the session never starts a new read. Thus there is no endless loop.
    if (operation === READ || result.code === "request_not_sent") {
      return;
    }
    const problem = "problem" in result ? result.problem : undefined;
    // After a problem with the status 4xx, the operation changed nothing. After each other
    // error, the client does not know if the server did the operation.
    const refused = problem !== undefined && problem.status < 500;
    if ((changesSession && !refused) || problem?.code === "unauthenticated") {
      void refresh();
    }
  });

  void refresh();
  return { get: () => state, subscribe: listeners.add, refresh };
}

const READ = "kernel.get_session";

/** Gives the state of an answer of `GET /v1/session`. */
function stateOf(result: Result<CurrentSession, KernelGetSessionCode>): SessionState {
  if (result.code !== "ok") {
    return { status: "error", error: result };
  }
  const { session, user, preferred_organization_id } = result.data;
  // API-13: the answer for an anonymous request has the member `session` with the value `null`.
  if (session === null) {
    return { status: "anonymous" };
  }
  if (!session || !user) {
    return { status: "error", error: { code: "invalid_response", status: 200 } };
  }
  return {
    status: "signed_in",
    session,
    user,
    ...(preferred_organization_id ? { preferred_organization_id } : {}),
  };
}

/** Returns `true` if a change from `a` to `b` tells nothing new to the application. */
function isSame(a: SessionState, b: SessionState): boolean {
  return JSON.stringify(withoutRequestId(a)) === JSON.stringify(withoutRequestId(b));
}

/** Removes the `request_id` of the problem document, because each document has a different one. */
function withoutRequestId(state: SessionState): object {
  return state.status === "error" && "problem" in state.error
    ? { ...state.error, problem: { ...state.error.problem, request_id: undefined } }
    : state;
}
