-- Records a use of a passkey, only if the server accepts its signature counter (PKY-4). The
-- server accepts a counter that goes forward, and two counters at zero. The same batch locks
-- the row first. Thus of two uses with the same counter, one changes the row.
-- Parameters: $1 the counter, $2 the backed-up flag, $3 the time of the use, $4 the passkey.
UPDATE pqauth_passkeys SET sign_count = $1, backed_up = $2, last_used_at = $3
WHERE id = $4 AND (sign_count < $1 OR (sign_count = 0 AND $1 = 0))
