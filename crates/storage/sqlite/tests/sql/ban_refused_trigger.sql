-- The fixture of the tests with a corrupt row: each ban gives an error of the database (STO-3).
-- The trigger runs after the deletion of the sessions, in the same transaction.
-- Parameters: none.
CREATE TRIGGER ban_refused
BEFORE INSERT ON pqauth_bans
BEGIN
    SELECT raise(ABORT, 'the test refuses the ban');
END
