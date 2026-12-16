-- Counts the rows of this feature that a purge of a user removes (STO-2, STO-19). A ban that the
-- user gave to a different user stays.
-- The kernel statement user_count_purge.sql first finds the deleted user.
-- Parameters: ? the identifier of the user, two times.
SELECT
    (SELECT count(*) FROM pqauth_global_roles WHERE user_id = ?) AS "global_roles!: i64",
    (SELECT count(*) FROM pqauth_bans WHERE user_id = ?) AS "bans!: i64"
