-- Deletes a maximum number of expired rows (STO-8).
-- Parameters: ? the time now, ? the time now, ? the maximum number of rows.
DELETE FROM pqauth_counters
WHERE window_end <= ?
    AND key IN (
        SELECT key FROM pqauth_counters WHERE window_end <= ? LIMIT ?
    )
