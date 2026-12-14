-- The fixture of the conformance suite: writes a counter (STO-8, STO-9).
-- Parameters: $1 the key, $2 the end of the window.
INSERT INTO pqauth_counters (key, count, window_end) VALUES ($1, 1, $2)
