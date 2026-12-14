-- The fixture of the race tests: writes a session with no method (STO-19).
-- Parameters: $1 the identifier, $2 the user, $3 the token digest, $4 the time of
-- creation, $5 the expiry.
INSERT INTO pqauth_sessions (
    id, user_id, token_digest, created_at, last_seen_at, idle_expires_at,
    absolute_expires_at, authenticated_at, assurance, fresh_assurance, classical, persistent
)
VALUES ($1, $2, $3, $4, $4, $5, $5, $4, 1, 1, false, false)
