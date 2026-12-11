-- Waits for the lock of the runner until the end of the transaction (STO-7).
-- Thus two runs on one database do not apply the same migration two times.
-- The key is a fixed number for pqauth. The lock makes no object in the database (STO-16).
-- Parameters: none.
SELECT pg_advisory_xact_lock(7062773470296883317)
