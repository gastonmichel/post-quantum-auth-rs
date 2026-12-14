-- Sets the value of a key until a time (STO-8).
-- Parameters: ? the key, ? the end of the life of the value, ? the value.
INSERT INTO pqauth_counters (key, count, window_end, value)
VALUES (?, 0, ?, ?)
ON CONFLICT (key) DO UPDATE SET
    count = 0,
    window_end = excluded.window_end,
    value = excluded.value
