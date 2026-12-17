-- Writes the flow row of an authorization request (OAP-7, STO-12). The batch writes the
-- challenge before it, and the scopes after it, in the same transaction.
-- Parameters: $1 the challenge, $2 the client, $3 the redirect URI, $4 the resource or null,
-- $5 the state or null, $6 the PKCE challenge, $7 the nonce or null, $8 the prompt or null,
-- $9 the maximum age or null, $10 the subject of the hint or null, $11 the digest of the cookie.
INSERT INTO pqauth_oauth_authorization_requests (
    challenge_id, client_id, redirect_uri, resource_id, state, code_challenge, nonce, prompt,
    max_age, hint_subject, binding_digest
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
