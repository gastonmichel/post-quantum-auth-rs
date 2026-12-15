-- Ends the newest mark of the email sign-in of an address. The batch of
-- replace_email_sign_in runs it after the lock (PWL-1, STO-3).
-- Parameters: $1 the lowercase form of the address.
UPDATE pqauth_pending_email_sign_ins
SET newest_for = NULL
WHERE newest_for = $1
