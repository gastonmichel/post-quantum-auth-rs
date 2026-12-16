-- Writes a grant in the batch that consumed its code (OAP-12, STO-3).
-- Parameters: ? the identifier, ? the user, ? the client, ? the resource or null for the issuer,
-- ? the session or null, ? the challenge of the code, ? the time of the authentication, ? the
-- time now.
INSERT INTO pqauth_oauth_grants (
    id, user_id, client_id, resource_id, session_id, code_id, authenticated_at, created_at
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
