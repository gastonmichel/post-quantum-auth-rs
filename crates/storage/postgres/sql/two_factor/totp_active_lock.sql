-- Locks the active TOTP factor of a user (TFA-4). The batch that replaces the recovery
-- codes runs it after the lock of the user row. Thus two batches of one user run one after
-- the other, and one set stays (STO-3). The lock ends with the transaction.
-- Parameters: $1 the user.
SELECT 1 AS "active!" FROM pqauth_totp WHERE user_id = $1 AND status = 'active' FOR UPDATE
