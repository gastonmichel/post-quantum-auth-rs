-- Ends the newest mark of the pending sign-up of an address. The batch of
-- replace_pending_sign_up runs it first (CRD-4, STO-3).
-- Parameters: $1 the lowercase form of the address.
UPDATE pqauth_pending_sign_ups
SET newest_for = NULL
WHERE newest_for = $1
