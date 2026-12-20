-- Adds one to a counter, in a window that starts at the first increment (STO-8).
-- When the window of the row ended, the count starts again at one in a new window.
-- A row that holds a value, live or expired, loses the value and starts a new window.
-- Parameters: $1 the key, $2 the time now, $3 the end of a new window.
-- Returns the count after the increment and the end of the window of the row.
INSERT INTO pqauth_counters (key, count, window_end)
VALUES ($1, 1, $3)
ON CONFLICT (key) DO UPDATE SET
    count = CASE
        WHEN pqauth_counters.window_end <= $2 OR pqauth_counters.value IS NOT NULL THEN 1
        ELSE pqauth_counters.count + 1
    END,
    window_end = CASE
        WHEN pqauth_counters.window_end <= $2 OR pqauth_counters.value IS NOT NULL THEN $3
        ELSE pqauth_counters.window_end
    END,
    value = NULL
RETURNING count, window_end
