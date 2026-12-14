-- Counts the pending email change rows that a purge of a user removes (CRD-6, STO-2,
-- STO-19). The kernel statement user_count_purge.sql first finds the deleted user.
-- Parameters: ? the identifier of the user.
SELECT count(*) AS "email_changes!: i64" FROM pqauth_pending_email_changes WHERE user_id = ?
