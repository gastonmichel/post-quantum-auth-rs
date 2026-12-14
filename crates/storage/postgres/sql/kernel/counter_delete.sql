-- Deletes the row of a key (STO-8).
-- Parameters: $1 the key.
DELETE FROM pqauth_counters WHERE key = $1
