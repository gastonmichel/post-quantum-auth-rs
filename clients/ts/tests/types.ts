// `tsc` examines this file. No test runs it. Each `@ts-expect-error` fails the examination if the
// next line has no error.
import {
  answerChallengeWithPasskey,
  createClient,
  createSessionStore,
  isPasskeyAutofillSupported,
  isPasskeySupported,
  registerPasskey,
  signInWithPasskey,
  stepUpWithPasskey,
} from "../src/index.ts";

const client = createClient({ baseUrl: "/auth" });

export async function api_11_a_result_has_only_the_codes_of_the_operation(): Promise<string> {
  const result = await client.credentials.signIn({ email: "a", password: "b" });
  // @ts-expect-error The operation does not have this code.
  if (result.code === "last_sign_in_method") return "";
  // @ts-expect-error The data exists only after a test of the code.
  void result.data;
  // @ts-expect-error A failure of the network has no problem document.
  if (result.code === "network_error") void result.problem;
  switch (result.code) {
    case "ok":
      return result.data.status;
    case "invalid_credentials":
    case "unknown_error":
      return result.problem.code;
    case "rate_limited":
      return String(result.retryAfter ?? 0);
    case "invalid_response":
      return String(result.status);
    case "request_not_sent":
      return result.reason;
    case "network_error":
    case "aborted":
      return result.code;
    case "account_disabled":
      return result.problem.disabled_until ?? "";
    default:
      // Each code that remains is a code of the operation.
      result.code satisfies
        | "email_not_verified"
        | "handoff_required"
        | "hook_unavailable"
        | "internal"
        | "malformed_request"
        | "origin_not_allowed"
        | "permission_denied"
        | "sign_up_not_permitted"
        | "unavailable"
        | "validation_failed";
      return result.problem.title;
  }
}

export function api_11_an_input_has_the_correct_fields(): void {
  void client.credentials.signIn({ email: "a", password: "b", remember_me: true });
  // @ts-expect-error The field `password` is missing.
  void client.credentials.signIn({ email: "a" });
  // @ts-expect-error The operation must have an input.
  void client.credentials.signIn();
  // @ts-expect-error The type of a field is not correct.
  void client.credentials.signIn({ email: "a", password: 1 });
  // @ts-expect-error The operation does not have this field.
  void client.credentials.signIn({ email: "a", password: "b", remember: true });
  // @ts-expect-error The transport of the client selects the transport of the token.
  void client.credentials.signIn({ email: "a", password: "b", token_transport: "body" });
  // @ts-expect-error The path parameter `id` is missing.
  void client.kernel.verifyChallenge({ method: "totp" });
  void client.admin.listUsers();
  void client.admin.listUsers({ limit: 50, cursor: null });
  // @ts-expect-error The type of a query parameter is not correct.
  void client.admin.listUsers({ limit: "50" });
  void client.kernel.signOut({ signal: new AbortController().signal });
  // @ts-expect-error The operation has no input.
  void client.kernel.signOut({ id: "a" });
}

export function api_11_the_client_has_no_operation_of_a_browser_flow(): void {
  // @ts-expect-error A browser uses this operation.
  void client.oauthProvider.authorize;
  // @ts-expect-error The provider sends the browser to this operation.
  void client.oauthClient.callback;
}

export function api_11_the_bearer_transport_must_have_its_two_functions(): void {
  // @ts-expect-error A rotated token is lost without `saveToken`.
  createClient({ baseUrl: "/auth", bearer: { token: () => "a" } });
}

export function api_11_the_state_tells_which_members_it_has(): string {
  const state = createSessionStore(client).get();
  // @ts-expect-error Only the state `signed_in` has a user.
  void state.user;
  // @ts-expect-error There is no state with this name.
  if (state.status === "signed_out") return "";
  return state.status === "signed_in" ? state.user.id : state.status;
}

export async function pky_6_an_error_of_the_browser_has_its_own_code(): Promise<string> {
  const result = await signInWithPasskey(client);
  if (result.code === "browser_error") {
    // @ts-expect-error An error of the browser has no problem document.
    void result.problem;
    return result.reason;
  }
  // @ts-expect-error The sign-in with a passkey does not have this code.
  if (result.code === "already_exists") return "";
  return result.code === "ok" ? result.data.status : result.code;
}

export function pky_6_the_ceremonies_have_the_correct_inputs(): void {
  void registerPasskey(client);
  // @ts-expect-error The name of a passkey is a text.
  void registerPasskey(client, { name: 1 });
  // @ts-expect-error The only mediation of a sign-in is "conditional".
  void signInWithPasskey(client, { mediation: "silent" });
  // @ts-expect-error The identifier of the challenge is missing.
  void answerChallengeWithPasskey(client, {});
  void stepUpWithPasskey(client, { signal: new AbortController().signal });
}

// The examples of the README.

export async function pky_6_the_examples_for_the_passkeys_are_correct(
  show: (text: string) => void,
  challenge: { id: string },
): Promise<void> {
  if (!isPasskeySupported()) return;
  const created = await registerPasskey(client, { name: "Laptop" });
  if (created.code === "browser_error" && created.reason === "already_registered") {
    show("This authenticator already has a passkey for your account.");
  }
  const autofill = new AbortController();
  if (await isPasskeyAutofillSupported()) {
    const result = await signInWithPasskey(
      client,
      { mediation: "conditional", remember_me: true },
      { signal: autofill.signal },
    );
    void result;
  }
  const answer = await answerChallengeWithPasskey(client, { id: challenge.id });
  const proof = await stepUpWithPasskey(client);
  void answer;
  void proof;
}

type Answer = { method: string; code: string } | { method: string; token: string };
type Proof = { method: string; code: string } | { method: string; password: string };

export async function api_7_the_example_for_a_challenge_is_correct(
  askUser: (methods: string[]) => Promise<Answer>,
): Promise<void> {
  const first = await client.credentials.signIn({ email: "a", password: "b" });
  let challenge = first.code === "ok" ? first.data.challenge : undefined;
  while (challenge) {
    const { id, methods, binding } = challenge;
    const answer = await askUser(methods);
    const next = await client.kernel.verifyChallenge(
      { id, ...answer },
      { challengeBinding: binding },
    );
    if (next.code === "ok") {
      challenge = next.data.challenge;
    } else if (next.code !== "invalid_credentials") {
      break;
    }
  }
}

export async function ses_5_the_example_for_a_step_up_is_correct(
  askUser: (methods: string[]) => Promise<Proof>,
): Promise<void> {
  let result = await client.kernel.listSessions();
  if (result.code === "reauthentication_required") {
    const answer = await askUser(result.problem.methods ?? []);
    const proof = await client.kernel.reauthenticate(answer);
    if (proof.code === "ok") {
      result = await client.kernel.listSessions();
    }
  }
}

declare const assertion: Parameters<typeof client.passkeys.signInVerify>[0];

export async function pky_14_a_passkey_sign_in_can_give_second_factor_only(): Promise<boolean> {
  const result = await client.passkeys.signInVerify(assertion);
  // The comparison fails the examination if the operation does not have the code.
  return result.code === "second_factor_only";
}
