-- The fixture of the conformance suite: reads the key of a counter (STO-9).
-- Parameters: ? the key.
SELECT key FROM pqauth_counters WHERE key = ?
