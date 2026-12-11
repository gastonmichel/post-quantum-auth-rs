-- Starts a transaction that holds the write lock of the database at once (STO-2, STO-7).
-- Thus two transactions never wait for each other to get the write lock, and a second
-- run of the migration runner waits until the first one ends.
-- Parameters: none.
BEGIN IMMEDIATE
