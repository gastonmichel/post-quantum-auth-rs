# pqauth TypeScript client

This package is the TypeScript client of the pqauth HTTP API. It has no dependencies, and it uses `fetch`.

This is an alpha version. The package is private, and no registry has it. Its interface can change. The rules are in the decision record API-11 (`spec/06-http-api.html`).

The source files are TypeScript files with only the syntax that Node can remove. Use a bundler, or use Node 24.7 or later. Node does not remove the types of a file in `node_modules`.

## Use it in a browser

The browser sends the session cookie. The client never sees the token.

```ts
import { createClient, createSessionStore } from "pqauth-client";

const client = createClient({ baseUrl: "/auth" });

const result = await client.credentials.signIn({ email, password });
switch (result.code) {
  case "ok":
    break; // Refer to "Answer a challenge".
  case "invalid_credentials":
    show("The address or the password is not correct.");
    break;
  case "rate_limited":
    show(`Wait ${result.retryAfter ?? 60} seconds.`);
    break;
  default:
    show("The sign-in failed.");
}
```

- `baseUrl` is the mount point of pqauth: a URL or a path.
- The first argument has the fields of the path, of the query and of the body together. The second argument has the options `signal` and `challengeBinding`.
- An operation with no input has only the second argument: `client.kernel.signOut({ signal })`.

## Results

A call does not throw. Make decisions from `code`, and never from the text of the problem document.

| `code` | Other members | Meaning |
|---|---|---|
| `ok` | `data` | The operation succeeded. `data` is `undefined` if the operation has no output. |
| A code of the operation | `problem`, `retryAfter` | The server refused the request. |
| `unknown_error` | `problem`, `retryAfter` | The server gave a code that this version does not know. `problem.code` has it. |
| `network_error` | | The client got no answer. The server possibly did the operation. |
| `aborted` | | The application stopped the call with `signal`. The server possibly did the operation. |
| `invalid_response` | `status` | The answer did not come from pqauth, for example the HTML page of a proxy. |
| `request_not_sent` | `reason` | The client did not send the request. For example, a path parameter was empty. |

On a different origin, a browser shows `Retry-After` only if the CORS configuration exposes this header. The layer `pqauth_axum::cors` exposes it.

## Use it with a bearer token

Use this transport for a native application, a command-line tool or a server. Enable it in the configuration of pqauth (API-4).

```ts
const client = createClient({
  baseUrl: "https://app.example.com/auth",
  bearer: {
    token: () => storage.read(),
    saveToken: (token) => storage.write(token),
  },
});
```

- The client calls `token` for each request. Give a session token, an API key, or `undefined`.
- The client calls `saveToken` with each new session token. A sign-in gives a new token, and also a step-up and a password change. The old token then stops.
- A new request waits until `saveToken` completes. Thus it uses the new token. An abort signal stops a request that waits.
- Do not call the client in `saveToken`, because that call waits for itself. Make sure that `saveToken` always completes.
- If `saveToken` fails, the client reports an error that does not contain the token. The result of the call still has the token.
- The client does not store a token. It does not write a token in an error or in a log.
- After a sign-out, delete the token from your storage.

## Answer a challenge

Each sign-in can answer `challenge_required` (API-7). Ask the user for one of the methods, and repeat this until the status is `complete`.

```ts
const first = await client.credentials.signIn({ email, password });
let challenge = first.code === "ok" ? first.data.challenge : undefined;
while (challenge) {
  const { id, methods, binding } = challenge;
  const answer = await askUser(methods); // For example { method: "totp", code: "123456" }.
  const next = await client.kernel.verifyChallenge(
    { id, ...answer },
    { challengeBinding: binding },
  );
  if (next.code === "ok") {
    challenge = next.data.challenge; // A second challenge can follow the first one.
  } else if (next.code !== "invalid_credentials") {
    break; // The challenge is not open now. Start the sign-in again.
  }
}
```

- Only a client with the bearer transport gets `binding`. A browser has this secret in a cookie.
- An incorrect answer gives `invalid_credentials`. The challenge stays open until the limit of attempts, thus you can ask the user again.
- The methods `totp`, `recovery_code` and `email_code` take the field `code`. The method `device_confirmation` takes the field `token`, from the link in the email.
- The method `passkey` takes the field `credential`: the assertion of the browser in the JSON form of WebAuthn (PKY-12). Get the options first with `client.passkeys.factorOptions`.
- For the method `totp_enrollment`, use `client.twoFactor.startEnrollment` and `client.twoFactor.confirmEnrollment`.

## Prove presence again

Some operations must have a fresh session (SES-5). They answer `reauthentication_required`, and `problem.methods` has the methods that the user can use.

```ts
let result = await client.kernel.listSessions();
if (result.code === "reauthentication_required") {
  const answer = await askUser(result.problem.methods ?? []);
  // For example { method: "password", password: "…" }.
  const proof = await client.kernel.reauthenticate(answer);
  if (proof.code === "ok") {
    result = await client.kernel.listSessions();
  }
}
```

The method `email_link` uses `client.passwordless.requestEmailStepUp`. The method `provider` uses `client.oauthClient.startStepUp`. The method `passkey` takes the field `credential`, with the options of `client.passkeys.stepUpOptions`.

## Passkeys

The client has a function for each WebAuthn ceremony (PKY-6). Each function calls the options route, the browser, and the verify route. It gives the result of the verify route without a change.

```ts
import {
  answerChallengeWithPasskey,
  isPasskeyAutofillSupported,
  isPasskeySupported,
  registerPasskey,
  signInWithPasskey,
  stepUpWithPasskey,
} from "pqauth-client";

// Register a passkey. The session must be fresh.
const created = await registerPasskey(client, { name: "Laptop" });
if (created.code === "browser_error" && created.reason === "already_registered") {
  show("This authenticator already has a passkey for your account.");
}

// Sign in with the autofill of the browser. Stop it before a different sign-in.
const autofill = new AbortController();
if (await isPasskeyAutofillSupported()) {
  const result = await signInWithPasskey(
    client,
    { mediation: "conditional", remember_me: true },
    { signal: autofill.signal },
  );
}

// Answer the second-factor challenge of a pending sign-in.
const answer = await answerChallengeWithPasskey(client, { id: challenge.id });

// Prove presence again.
const proof = await stepUpWithPasskey(client);
```

- Call `isPasskeySupported()` before you show a passkey button.
- An error of the browser has the code `browser_error`. The member `reason` is `canceled`, `already_registered`, `not_supported` or `unknown`. With `unknown`, the member `error` has the error of the browser.
- If the options of the server are not correct base64url, the result is `invalid_response`.
- The client uses `PublicKeyCredential.parseCreationOptionsFromJSON`, `parseRequestOptionsFromJSON` and `toJSON()`. For an old browser, it converts the options and the credential itself.
- Each function has the option `browser`. A test can give a fake browser with it.
- The options of the server are valid for five minutes (PKY-4). A request with `mediation: "conditional"` can wait longer on an open page. Then the verify route gives `invalid_token`. Start the autofill again with new options.
- Only some authenticators support ML-DSA at this time. A browser with no such authenticator cannot register a passkey. The registration then fails, and the reason is usually `not_supported`.

## Session store

```ts
const session = createSessionStore(client);

const unsubscribe = session.subscribe((state) => render(state));
render(session.get());
await session.refresh();
```

- The states are `loading`, `anonymous`, `signed_in` (with `session` and `user`) and `error` (with the failed result).
- The store starts its first read when you make it. Thus make it in the browser and not during a render on the server.
- The store reads the session again after an operation that can change the session, and after the code `unauthenticated`. The state does not change until the answer comes.
- `subscribe` calls the function after each change, and not immediately.
- The store does not see a change that occurs in a different tab. Call `refresh`, for example when the page becomes visible.

The state is only for the user interface. The server examines each request.

## Not in this client

A browser or a standard OAuth library uses these operations. Thus the client does not have them:

- The operations that answer with a redirect or take a form. Examples are the OAuth callback, and the authorization endpoint and the token endpoint of the provider.
- The operations that take the OAuth access token: the userinfo endpoint.
- The documents with a path that starts with `/.well-known/`. The key set is also available with `client.tokens.jwks()`.

## Change the client

`src/generated.ts` comes from the route table. Do not change it by hand. Run these commands from the root of the repository:

```sh
scripts/dev.sh cargo xtask client
scripts/dev.sh tsc --project clients/ts
scripts/dev.sh node --test "clients/ts/tests/*.test.ts"
```

`tsc` and Node come from the Nix flake. No command installs an npm package.
