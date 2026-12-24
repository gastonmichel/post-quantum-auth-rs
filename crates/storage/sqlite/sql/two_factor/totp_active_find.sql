-- Finds the active TOTP factor or the choice of a passkey of a user (TFA-4, PKY-12). The batch
-- that replaces the recovery codes runs it first. SQLite has one writer, and the batch takes
-- the write lock at its start. Thus two batches of one user run one after the other.
-- Parameters: ? the user, ? the user.
SELECT 1 AS "active!: i64"
WHERE EXISTS (SELECT 1 FROM pqauth_totp WHERE user_id = ? AND status = 'active')
    OR EXISTS (SELECT 1 FROM pqauth_passkey_factors WHERE user_id = ?)
