-- Writes a grant in the batch that consumed its code (OAP-12, STO-3).
-- Parameters: $1 the identifier, $2 the user, $3 the client, $4 the resource or null for the
-- issuer, $5 the session or null, $6 the challenge of the code, $7 the time of the
-- authentication, $8 the time now.
INSERT INTO pqauth_oauth_grants (
    id, user_id, client_id, resource_id, session_id, code_id, authenticated_at, created_at
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
