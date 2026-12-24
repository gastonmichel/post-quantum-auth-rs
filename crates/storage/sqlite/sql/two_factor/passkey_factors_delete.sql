-- Deletes the choice of a user to use a passkey as a second factor, in the batch of
-- remove_factors (PKY-12, TFA-4). The batch finds the user first. The passkeys stay.
-- Parameters: ? the user.
DELETE FROM pqauth_passkey_factors WHERE user_id = ? RETURNING 1 AS "on!: i64"
