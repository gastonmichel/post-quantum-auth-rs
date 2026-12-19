-- The fixture of the list tests: writes a session of a user (STO-3).
-- The statement casts the identifier from a blob to TEXT. Thus a test can write an
-- identifier that is not UTF-8. pqauth does not write such a value.
-- Parameters: ? the identifier as a blob, ? the user, ? the token digest.
INSERT INTO pqauth_sessions (
    id, user_id, token_digest, created_at, last_seen_at, idle_expires_at,
    absolute_expires_at, authenticated_at, assurance, fresh_assurance, classical, persistent
)
VALUES (CAST(? AS TEXT), ?, ?, 0, 0, 0, 0, 0, 1, 1, 0, 0)
