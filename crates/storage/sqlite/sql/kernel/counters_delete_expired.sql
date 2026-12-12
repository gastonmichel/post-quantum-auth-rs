-- Deletes counters whose window ended, at most a limit of rows (STO-8, STO-9).
-- Parameters: ? the time now, ? the maximum count of rows.
DELETE FROM pqauth_counters
WHERE key IN (
    SELECT key FROM pqauth_counters
    WHERE window_end <= ?
    LIMIT ?
)
