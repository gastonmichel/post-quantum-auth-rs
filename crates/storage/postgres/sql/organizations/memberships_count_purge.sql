-- Counts the rows of this feature that a purge of a user removes (STO-2, STO-19).
-- The kernel statement user_count_purge.sql first finds the deleted user.
-- Parameters: $1 the identifier of the user.
SELECT
    (SELECT count(*) FROM pqauth_memberships WHERE user_id = $1) AS "memberships!",
    (SELECT count(*) FROM pqauth_membership_roles WHERE user_id = $1) AS "membership_roles!",
    (
        SELECT count(*) FROM pqauth_session_organizations AS so
        JOIN pqauth_sessions AS s ON s.id = so.session_id
        WHERE s.user_id = $1
    ) AS "session_organizations!"
