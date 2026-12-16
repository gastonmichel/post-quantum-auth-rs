-- Writes the flow row of an authorization code (OAP-7, STO-12). The batch writes the challenge
-- before it, and the scopes after it, in the same transaction.
-- Parameters: $1 the challenge, $2 the client, $3 the session, $4 the redirect URI, $5 the
-- resource or null, $6 the PKCE challenge, $7 the nonce or null, $8 the time of the
-- authentication.
INSERT INTO pqauth_oauth_authorization_codes (
    challenge_id, client_id, session_id, redirect_uri, resource_id, code_challenge, nonce,
    authenticated_at
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
