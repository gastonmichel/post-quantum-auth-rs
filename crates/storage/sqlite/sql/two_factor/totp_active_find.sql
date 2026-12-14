-- Finds the active TOTP factor of a user (TFA-4). The batch that replaces the recovery
-- codes runs it first. SQLite has one writer, and the batch takes the write lock at its
-- start. Thus two batches of one user run one after the other.
-- Parameters: ? the user.
SELECT 1 AS "active!: i64" FROM pqauth_totp WHERE user_id = ? AND status = 'active'
