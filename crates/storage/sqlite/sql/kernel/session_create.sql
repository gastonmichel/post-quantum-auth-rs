-- Writes a session row. The batch of create_session writes it first, and then one row
-- for each method with session_method_create.sql, in one transaction (STO-2, STO-11).
-- Parameters: ? the identifier, ? the user, ? the token digest, ? the time of
-- creation, ? last_seen_at, ? idle_expires_at, ? absolute_expires_at,
-- ? authenticated_at, ? assurance, ? fresh_assurance, ? classical,
-- ? persistent, ? the client address as text, ? the user agent.
INSERT INTO pqauth_sessions (
    id, user_id, token_digest, created_at, last_seen_at, idle_expires_at,
    absolute_expires_at, authenticated_at, assurance, fresh_assurance,
    classical, persistent, ip, user_agent
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
