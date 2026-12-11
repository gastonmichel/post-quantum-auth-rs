-- Writes a use of a session, only if last_seen_at is before a limit (SES-2).
-- One conditional update. The count of affected rows tells if the store wrote the row.
-- Parameters: ? the time of the use, ? the new idle limit, ? the identifier, ? the limit.
UPDATE pqauth_sessions
SET last_seen_at = ?, idle_expires_at = ?
WHERE id = ? AND last_seen_at < ?
