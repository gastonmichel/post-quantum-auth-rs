-- Writes the flow row of an authorization request (OAP-7, STO-12). The batch writes the
-- challenge before it, and the scopes after it, in the same transaction.
-- Parameters: ? the challenge, ? the client, ? the redirect URI, ? the resource or null,
-- ? the state or null, ? the PKCE challenge, ? the nonce or null, ? the prompt or null,
-- ? the maximum age or null, ? the subject of the hint or null, ? the digest of the cookie.
INSERT INTO pqauth_oauth_authorization_requests (
    challenge_id, client_id, redirect_uri, resource_id, state, code_challenge, nonce, prompt,
    max_age, hint_subject, binding_digest
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
