-- Counts the active TOTP factor of a user, in the batch that writes the choice of a passkey
-- (PKY-12, TFA-4). With an active factor, the recovery codes stay.
-- Parameters: ? the user.
SELECT count(*) AS "active!: i64" FROM pqauth_totp WHERE user_id = ? AND status = 'active'
