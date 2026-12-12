-- Reads the value of a key that did not expire (STO-8). A counter has no value.
-- Parameters: $1 the key, $2 the time now.
SELECT value FROM pqauth_counters WHERE key = $1 AND window_end > $2
