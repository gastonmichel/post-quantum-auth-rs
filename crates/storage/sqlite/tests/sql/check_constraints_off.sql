-- The fixture of the corrupt row tests: this connection does not examine the CHECK constraints
-- (STO-3). Thus a test can write a value that only a different program can write.
-- Parameters: none.
PRAGMA ignore_check_constraints = ON
