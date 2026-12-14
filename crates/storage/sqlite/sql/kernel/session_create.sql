-- Writes a session row. The batch of create_session writes it first, and then one row
-- for each method with session_method_create.sql, in one transaction (STO-2, STO-11).
-- The insert writes no row if the principal of the user has the mark of a soft delete
-- (STO-19). The write transaction of the batch also holds the lock that the delete batch
-- must get. Thus the two batches cannot pass each other. An unknown user goes to the
-- insert, and the foreign key refuses it (STO-14).
-- Parameters: ? the identifier, ? the user, ? the token digest, ? the time of
-- creation, ? last_seen_at, ? idle_expires_at, ? absolute_expires_at,
-- ? authenticated_at, ? assurance, ? fresh_assurance, ? classical,
-- ? persistent, ? the client address as text, ? the user agent, ? the user again.
INSERT INTO pqauth_sessions (
    id, user_id, token_digest, created_at, last_seen_at, idle_expires_at,
    absolute_expires_at, authenticated_at, assurance, fresh_assurance,
    classical, persistent, ip, user_agent
)
SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
WHERE (SELECT deleted_at IS NULL FROM pqauth_principals WHERE id = ?) IS NOT FALSE
