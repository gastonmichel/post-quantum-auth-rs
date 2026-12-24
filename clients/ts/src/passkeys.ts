// The WebAuthn helpers of the client (PKY-6). Each ceremony calls the options route, the browser,
// and the verify route of the generated client. The server uses the JSON forms of WebAuthn.

import type { Client } from "./client.ts";
import type {
  AssertionCredential,
  CreationOptions,
  CredentialDescriptor,
  KernelReauthenticateCode,
  KernelReauthenticateOutput,
  KernelVerifyChallengeCode,
  KernelVerifyChallengeOutput,
  PasskeysFactorOptionsCode,
  PasskeysRegistrationOptionsCode,
  PasskeysRegistrationVerifyCode,
  PasskeysRegistrationVerifyOutput,
  PasskeysSignInOptionsCode,
  PasskeysSignInVerifyCode,
  PasskeysSignInVerifyOutput,
  PasskeysStepUpOptionsCode,
  RegistrationCredential,
  RequestOptions,
} from "./generated.ts";
import type { CallOptions, Result } from "./transport.ts";

/** The parts of the browser that the helpers use. A test can give a fake one. */
export interface PasskeyBrowser {
  /** `navigator.credentials`. */
  credentials?:
    | {
        create(options: CredentialCreationOptions): Promise<Credential | null>;
        get(options: CredentialRequestOptions): Promise<Credential | null>;
      }
    | undefined;
  /** The global `PublicKeyCredential`. An old browser does not have all of its functions. */
  PublicKeyCredential?:
    | {
        parseCreationOptionsFromJSON?(
          options: PublicKeyCredentialCreationOptionsJSON,
        ): PublicKeyCredentialCreationOptions;
        parseRequestOptionsFromJSON?(
          options: PublicKeyCredentialRequestOptionsJSON,
        ): PublicKeyCredentialRequestOptions;
        isConditionalMediationAvailable?(): Promise<boolean>;
      }
    | undefined;
}

/** The options of a ceremony. */
export interface PasskeyCallOptions extends CallOptions {
  /** The default is the browser of the page. */
  browser?: PasskeyBrowser;
}

/** The result of a ceremony: the result of the API, or an error of the browser. */
export type PasskeyResult<Data, Code extends string> = Result<Data, Code> | BrowserFailure;

/** An error of the browser. The client sent no answer of the authenticator to the server. */
export interface BrowserFailure {
  code: "browser_error";
  /**
   * - `canceled`: the user stopped the ceremony, or the time limit ended.
   * - `already_registered`: the authenticator already has a passkey of this user.
   * - `not_supported`: the browser or the authenticator cannot do the ceremony.
   * - `unknown`: a different error. `error` has it.
   */
  reason: "canceled" | "already_registered" | "not_supported" | "unknown";
  /** The error of the browser, if it gave one. */
  error?: unknown;
}

/**
 * Returns `true` if the browser has WebAuthn. Some authenticators do not have ML-DSA at this time.
 * Thus a registration can still fail with `not_supported`.
 */
export function isPasskeySupported(browser: PasskeyBrowser = defaultBrowser()): boolean {
  return (
    browser.PublicKeyCredential !== undefined &&
    typeof browser.credentials?.create === "function" &&
    typeof browser.credentials.get === "function"
  );
}

/** Returns `true` if the browser can show the passkeys in the autofill of a field. */
export async function isPasskeyAutofillSupported(
  browser: PasskeyBrowser = defaultBrowser(),
): Promise<boolean> {
  try {
    return (
      isPasskeySupported(browser) &&
      (await browser.PublicKeyCredential?.isConditionalMediationAvailable?.()) === true
    );
  } catch {
    return false;
  }
}

/** Registers a passkey for the user of the session (PKY-9). The session must be fresh. */
export async function registerPasskey(
  client: Client,
  input: { name?: string } = {},
  options: PasskeyCallOptions = {},
): Promise<
  PasskeyResult<
    PasskeysRegistrationVerifyOutput,
    PasskeysRegistrationOptionsCode | PasskeysRegistrationVerifyCode
  >
> {
  const { browser = defaultBrowser(), ...call } = options;
  if (!isPasskeySupported(browser)) {
    return NOT_SUPPORTED;
  }
  const start = await client.passkeys.registrationOptions(call);
  if (start.code !== "ok") {
    return start;
  }
  const credential = await attest(browser, start.data, call.signal);
  if ("code" in credential) {
    return credential;
  }
  const name = input.name === undefined ? {} : { name: input.name };
  return client.passkeys.registrationVerify({ credential, ...name }, call);
}

/**
 * Signs in with a passkey (PKY-10). With `mediation: "conditional"`, the browser shows the
 * passkeys in the autofill of a field. Stop that request with `signal` before a different sign-in.
 */
export async function signInWithPasskey(
  client: Client,
  input: { remember_me?: boolean; mediation?: "conditional" } = {},
  options: PasskeyCallOptions = {},
): Promise<
  PasskeyResult<PasskeysSignInVerifyOutput, PasskeysSignInOptionsCode | PasskeysSignInVerifyCode>
> {
  const { browser = defaultBrowser(), ...call } = options;
  if (!isPasskeySupported(browser)) {
    return NOT_SUPPORTED;
  }
  const start = await client.passkeys.signInOptions(call);
  if (start.code !== "ok") {
    return start;
  }
  const credential = await assert(browser, start.data, input.mediation, call.signal);
  if ("code" in credential) {
    return credential;
  }
  const rememberMe = input.remember_me === undefined ? {} : { remember_me: input.remember_me };
  return client.passkeys.signInVerify({ credential, ...rememberMe }, call);
}

/**
 * Answers the second-factor challenge `id` of a pending sign-in with a passkey (PKY-12). A client
 * with the bearer transport gives the binding of the challenge in `challengeBinding`.
 */
export async function answerChallengeWithPasskey(
  client: Client,
  input: { id: string; trust_device?: boolean },
  options: PasskeyCallOptions = {},
): Promise<
  PasskeyResult<KernelVerifyChallengeOutput, PasskeysFactorOptionsCode | KernelVerifyChallengeCode>
> {
  const { browser = defaultBrowser(), ...call } = options;
  if (!isPasskeySupported(browser)) {
    return NOT_SUPPORTED;
  }
  const start = await client.passkeys.factorOptions({ id: input.id }, call);
  if (start.code !== "ok") {
    return start;
  }
  const credential = await assert(browser, start.data, undefined, call.signal);
  if ("code" in credential) {
    return credential;
  }
  const trust = input.trust_device === undefined ? {} : { trust_device: input.trust_device };
  return client.kernel.verifyChallenge(
    { id: input.id, method: "passkey", credential, ...trust },
    call,
  );
}

/** Proves the presence of the user again with a passkey, for a fresh session (PKY-12, SES-5). */
export async function stepUpWithPasskey(
  client: Client,
  options: PasskeyCallOptions = {},
): Promise<
  PasskeyResult<KernelReauthenticateOutput, PasskeysStepUpOptionsCode | KernelReauthenticateCode>
> {
  const { browser = defaultBrowser(), ...call } = options;
  if (!isPasskeySupported(browser)) {
    return NOT_SUPPORTED;
  }
  const start = await client.passkeys.stepUpOptions(call);
  if (start.code !== "ok") {
    return start;
  }
  const credential = await assert(browser, start.data, undefined, call.signal);
  if ("code" in credential) {
    return credential;
  }
  return client.kernel.reauthenticate({ method: "passkey", credential }, call);
}

/** The end of a ceremony before the verify route. */
type Stop = BrowserFailure | { code: "aborted" } | { code: "invalid_response"; status: number };

const NOT_SUPPORTED: BrowserFailure = { code: "browser_error", reason: "not_supported" };

/** Options from the server that the client cannot convert. The status was 2xx. */
const INVALID_OPTIONS = { code: "invalid_response", status: 200 } as const;

/** Asks the browser for a new credential, and gives its JSON form. */
async function attest(
  browser: PasskeyBrowser,
  json: CreationOptions,
  signal: AbortSignal | undefined,
): Promise<RegistrationCredential | Stop> {
  let publicKey: PublicKeyCredentialCreationOptions;
  try {
    publicKey = creationOptions(json, browser);
  } catch {
    return INVALID_OPTIONS;
  }
  try {
    const created = await browser.credentials!.create({ publicKey, ...(signal ? { signal } : {}) });
    return created
      ? registrationJSON(created as unknown as BrowserCredential)
      : { code: "browser_error", reason: "unknown" };
  } catch (error) {
    return failure(error, "create", signal);
  }
}

/** Asks the browser for an assertion, and gives its JSON form. */
async function assert(
  browser: PasskeyBrowser,
  json: RequestOptions,
  mediation: CredentialMediationRequirement | undefined,
  signal: AbortSignal | undefined,
): Promise<AssertionCredential | Stop> {
  let publicKey: PublicKeyCredentialRequestOptions;
  try {
    publicKey = requestOptions(json, browser);
  } catch {
    return INVALID_OPTIONS;
  }
  try {
    const got = await browser.credentials!.get({
      publicKey,
      ...(mediation ? { mediation } : {}),
      ...(signal ? { signal } : {}),
    });
    return got
      ? assertionJSON(got as unknown as BrowserCredential)
      : { code: "browser_error", reason: "unknown" };
  } catch (error) {
    return failure(error, "get", signal);
  }
}

/** Gives the result for an error of the browser. The result keeps the error. */
function failure(
  error: unknown,
  ceremony: "create" | "get",
  signal: AbortSignal | undefined,
): BrowserFailure | { code: "aborted" } {
  if (signal?.aborted) {
    return { code: "aborted" };
  }
  const name = typeof error === "object" && error !== null && "name" in error ? error.name : "";
  const reason =
    name === "NotAllowedError"
      ? "canceled"
      : name === "NotSupportedError"
        ? "not_supported"
        : name === "InvalidStateError" && ceremony === "create"
          ? "already_registered"
          : "unknown";
  return { code: "browser_error", reason, error };
}

/** The browser of the page. */
function defaultBrowser(): PasskeyBrowser {
  return {
    credentials: globalThis.navigator?.credentials,
    PublicKeyCredential: globalThis.PublicKeyCredential,
  };
}

/** The members of a credential that the fallback reads. */
interface BrowserCredential {
  id: string;
  type: string;
  rawId: ArrayBuffer;
  response: {
    clientDataJSON: ArrayBuffer;
    attestationObject?: ArrayBuffer;
    getTransports?(): string[];
    authenticatorData?: ArrayBuffer;
    signature?: ArrayBuffer;
    userHandle?: ArrayBuffer | null;
  };
  getClientExtensionResults?(): AuthenticationExtensionsClientOutputs;
  toJSON?(): unknown;
}

/** Converts the creation options of the server for `navigator.credentials.create`. */
function creationOptions(
  json: CreationOptions,
  browser: PasskeyBrowser,
): PublicKeyCredentialCreationOptions {
  const helpers = browser.PublicKeyCredential;
  if (helpers?.parseCreationOptionsFromJSON) {
    return helpers.parseCreationOptionsFromJSON(json as PublicKeyCredentialCreationOptionsJSON);
  }
  return {
    ...json,
    challenge: decode(json.challenge),
    user: { ...json.user, id: decode(json.user.id) },
    excludeCredentials: json.excludeCredentials.map(descriptor),
  } as PublicKeyCredentialCreationOptions;
}

/** Converts the request options of the server for `navigator.credentials.get`. */
function requestOptions(
  json: RequestOptions,
  browser: PasskeyBrowser,
): PublicKeyCredentialRequestOptions {
  const helpers = browser.PublicKeyCredential;
  if (helpers?.parseRequestOptionsFromJSON) {
    return helpers.parseRequestOptionsFromJSON(json as PublicKeyCredentialRequestOptionsJSON);
  }
  return {
    ...json,
    challenge: decode(json.challenge),
    allowCredentials: json.allowCredentials.map(descriptor),
  } as PublicKeyCredentialRequestOptions;
}

function descriptor(json: CredentialDescriptor): PublicKeyCredentialDescriptor {
  return { ...json, id: decode(json.id) } as PublicKeyCredentialDescriptor;
}

/** Gives the JSON form of a new credential. */
function registrationJSON(credential: BrowserCredential): RegistrationCredential {
  if (credential.toJSON) {
    return credential.toJSON() as RegistrationCredential;
  }
  const { response } = credential;
  const transports = response.getTransports ? { transports: response.getTransports() } : {};
  const credProps = credential.getClientExtensionResults?.().credProps;
  return {
    id: credential.id,
    rawId: encode(credential.rawId),
    type: credential.type,
    response: {
      clientDataJSON: encode(response.clientDataJSON),
      attestationObject: encode(response.attestationObject!),
      ...transports,
    },
    clientExtensionResults: credProps ? { credProps } : {},
  };
}

/** Gives the JSON form of an assertion. A user handle that is `null` has no member. */
function assertionJSON(credential: BrowserCredential): AssertionCredential {
  if (credential.toJSON) {
    const json = credential.toJSON() as AssertionCredential;
    const response: Record<string, unknown> = { ...json.response };
    if (response["userHandle"] === null) {
      delete response["userHandle"];
    }
    return { ...json, response } as AssertionCredential;
  }
  const { response } = credential;
  const handle = response.userHandle ? { userHandle: encode(response.userHandle) } : {};
  return {
    id: credential.id,
    rawId: encode(credential.rawId),
    type: credential.type,
    response: {
      clientDataJSON: encode(response.clientDataJSON),
      authenticatorData: encode(response.authenticatorData!),
      signature: encode(response.signature!),
      ...handle,
    },
  };
}

/**
 * Decodes base64url text without padding. It throws for a text that is not base64url, and for a
 * text with bits that are not zero after the last byte.
 */
function decode(text: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) {
    throw new TypeError("the text is not base64url");
  }
  const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  const value = Uint8Array.from(binary, (letter) => letter.charCodeAt(0));
  // A text with bits that are not zero after the last byte is not the canonical form.
  if (encode(value.buffer) !== text) {
    throw new TypeError("the text is not base64url");
  }
  return value;
}

/** Encodes bytes as base64url text without padding. */
function encode(value: ArrayBuffer): string {
  let binary = "";
  for (const byte of new Uint8Array(value)) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
