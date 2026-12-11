-- The fixture of the conformance suite: reads the attempt count of a challenge, also
-- for a deleted user (STO-19).
-- Parameters: ? the identifier of the challenge.
SELECT attempts FROM pqauth_challenges WHERE id = ?
