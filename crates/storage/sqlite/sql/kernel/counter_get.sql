-- Reads the value of a key that did not expire (STO-8). A counter has no value.
-- Parameters: ? the key, ? the time now.
SELECT value FROM pqauth_counters WHERE key = ? AND window_end > ?
