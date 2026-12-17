-- Changes the new address of the pending email change of a user. No function of the store does
-- this. The test of the guard of an answer uses it (CRD-6, STO-3).
-- Parameters: ? the new address, ? the user.
UPDATE pqauth_pending_email_changes
SET email = ?
WHERE user_id = ?
