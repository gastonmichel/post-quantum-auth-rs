-- Sets the value of a key until a time (STO-8).
-- Parameters: $1 the key, $2 the end of the life of the value, $3 the value.
INSERT INTO pqauth_counters (key, count, window_end, value)
VALUES ($1, 0, $2, $3)
ON CONFLICT (key) DO UPDATE SET
    count = 0,
    window_end = excluded.window_end,
    value = excluded.value
