-- The fixture of the race tests: moves the end of the window of a counter (STO-8, STO-9).
-- Parameters: $1 the key, $2 the new end of the window.
UPDATE pqauth_counters SET window_end = $2 WHERE key = $1
