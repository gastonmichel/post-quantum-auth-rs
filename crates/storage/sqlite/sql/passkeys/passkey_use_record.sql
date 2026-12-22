-- Records a use of a passkey, only if the server accepts its signature counter (PKY-4). The
-- server accepts a counter that goes forward, and two counters at zero. The comparison and
-- the write are one statement. Thus of two uses with the same counter, one changes the row.
-- Parameters: ? the counter, ? the backed-up flag, ? the time of the use, ? the passkey,
-- ? the counter, ? the counter.
UPDATE pqauth_passkeys SET sign_count = ?, backed_up = ?, last_used_at = ?
WHERE id = ? AND (sign_count < ? OR (sign_count = 0 AND ? = 0))
