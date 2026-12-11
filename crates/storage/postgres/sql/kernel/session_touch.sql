-- Writes a use of a session, only if last_seen_at is before a limit (SES-2).
-- One conditional update. The count of affected rows tells if the store wrote the row.
-- Parameters: $1 the identifier, $2 the time of the use, $3 the new idle limit, $4 the limit.
UPDATE pqauth_sessions
SET last_seen_at = $2, idle_expires_at = $3
WHERE id = $1 AND last_seen_at < $4
