-- Adds one to a counter, in a window that starts at the first increment (STO-8).
-- When the window of the row ended, the count starts again at one in a new window.
-- A row that holds a value, live or expired, loses the value and starts a new window.
-- Each expression of SET reads the values of the row before the update.
-- Parameters: ? the key, ? the end of a new window, ? the time now, ? the time now.
-- Returns the count after the increment and the end of the window of the row.
INSERT INTO pqauth_counters (key, count, window_end)
VALUES (?, 1, ?)
ON CONFLICT (key) DO UPDATE SET
    count = CASE
        WHEN pqauth_counters.window_end <= ? OR pqauth_counters.value IS NOT NULL THEN 1
        ELSE pqauth_counters.count + 1
    END,
    window_end = CASE
        WHEN pqauth_counters.window_end <= ? OR pqauth_counters.value IS NOT NULL THEN excluded.window_end
        ELSE pqauth_counters.window_end
    END,
    value = NULL
RETURNING count, window_end
