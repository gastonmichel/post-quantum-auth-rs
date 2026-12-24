export type * from "./generated.ts";
export { createClient } from "./client.ts";
export type { Client, OperationEvent } from "./client.ts";
export type {
  BearerOptions,
  CallOptions,
  ClientOptions,
  Failure,
  ProblemFailure,
  Result,
} from "./transport.ts";
export { createSessionStore } from "./session.ts";
export type { SessionState, SessionStore } from "./session.ts";
export {
  answerChallengeWithPasskey,
  isPasskeyAutofillSupported,
  isPasskeySupported,
  registerPasskey,
  signInWithPasskey,
  stepUpWithPasskey,
} from "./passkeys.ts";
export type {
  BrowserFailure,
  PasskeyBrowser,
  PasskeyCallOptions,
  PasskeyResult,
} from "./passkeys.ts";
