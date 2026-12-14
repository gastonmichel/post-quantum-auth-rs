-- Ends the newest mark of the email sign-in of an address. The batch of
-- replace_email_sign_in runs it first (PWL-1, STO-3).
-- Parameters: ? the lowercase form of the address.
UPDATE pqauth_pending_email_sign_ins
SET newest_for = NULL
WHERE newest_for = ?
