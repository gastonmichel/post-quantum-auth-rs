-- Deletes a maximum number of expired rows (STO-8).
-- The outer condition examines each row again. Thus a row that an increment
-- started again after the inner select stays.
-- Parameters: $1 the time now, $2 the maximum number of rows.
DELETE FROM pqauth_counters
WHERE window_end <= $1
    AND key IN (
        SELECT key FROM pqauth_counters WHERE window_end <= $1 LIMIT $2
    )
