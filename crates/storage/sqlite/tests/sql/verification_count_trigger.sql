-- Writes the count of the challenges into the name of a user when the address of the user becomes
-- verified. The trigger runs in the transaction of the verification. Thus a test knows which links
-- were there before the verification (CRD-4, STO-3).
-- Parameters: none.
CREATE TRIGGER challenges_at_verification
AFTER UPDATE OF email_verified_at ON pqauth_users
BEGIN
    UPDATE pqauth_users
    SET name = (SELECT count(*) FROM pqauth_challenges)
    WHERE id = new.id;
END
