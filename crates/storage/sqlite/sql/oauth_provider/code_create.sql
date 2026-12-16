-- Writes the flow row of an authorization code (OAP-7, STO-12). The batch writes the challenge
-- before it, and the scopes after it, in the same transaction.
-- Parameters: ? the challenge, ? the client, ? the session, ? the redirect URI, ? the
-- resource or null, ? the PKCE challenge, ? the nonce or null, ? the time of the
-- authentication.
INSERT INTO pqauth_oauth_authorization_codes (
    challenge_id, client_id, session_id, redirect_uri, resource_id, code_challenge, nonce,
    authenticated_at
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
