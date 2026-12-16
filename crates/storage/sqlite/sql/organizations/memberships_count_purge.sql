-- Counts the rows of this feature that a purge of a user removes (STO-2, STO-19).
-- The kernel statement user_count_purge.sql first finds the deleted user.
-- Parameters: ? the user, ? the user, ? the user.
SELECT
    (SELECT count(*) FROM pqauth_memberships WHERE user_id = ?) AS "memberships!: i64",
    (SELECT count(*) FROM pqauth_membership_roles WHERE user_id = ?) AS "membership_roles!: i64",
    (
        SELECT count(*) FROM pqauth_session_organizations AS so
        JOIN pqauth_sessions AS s ON s.id = so.session_id
        WHERE s.user_id = ?
    ) AS "session_organizations!: i64"
