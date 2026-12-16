-- Counts the rows of this feature that a purge of a user removes (STO-2, STO-19). A ban that the
-- user gave to a different user stays.
-- The kernel statement user_count_purge.sql first finds the deleted user.
-- Parameters: $1 the identifier of the user.
SELECT
    (SELECT count(*) FROM pqauth_global_roles WHERE user_id = $1) AS "global_roles!",
    (SELECT count(*) FROM pqauth_bans WHERE user_id = $1) AS "bans!"
