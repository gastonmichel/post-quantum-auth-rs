-- Counts the rows that a purge of a deleted user removes, in each table that the
-- foreign keys reach from the user (STO-14, STO-19). The purge deletes the principal
-- (STO-20). This statement reads a deleted user. Thus it is in the list of exceptions.
-- Parameters: ? the identifier of the user.
-- Returns one row, or no row if no deleted user exists.
SELECT
    (SELECT count(*) FROM pqauth_users AS u WHERE u.id = pr.id) AS "users!: i64",
    (SELECT count(*) FROM pqauth_sessions AS s WHERE s.user_id = pr.id) AS "sessions!: i64",
    (
        SELECT count(*) FROM pqauth_session_methods AS m
        JOIN pqauth_sessions AS s ON s.id = m.session_id
        WHERE s.user_id = pr.id
    ) AS "session_methods!: i64",
    (SELECT count(*) FROM pqauth_challenges AS c WHERE c.user_id = pr.id) AS "challenges!: i64",
    (
        SELECT count(*) FROM pqauth_pending_sign_ins AS p
        LEFT JOIN pqauth_challenges AS c ON c.id = p.challenge_id
        LEFT JOIN pqauth_devices AS d ON d.id = p.known_device_id
        WHERE c.user_id = pr.id OR d.user_id = pr.id
    ) AS "pending_sign_ins!: i64",
    (SELECT count(*) FROM pqauth_devices AS d WHERE d.user_id = pr.id) AS "devices!: i64",
    (SELECT count(*) FROM pqauth_passwords AS pw WHERE pw.user_id = pr.id) AS "passwords!: i64"
FROM pqauth_principals AS pr
WHERE pr.id = ? AND pr.kind = 'user' AND pr.deleted_at IS NOT NULL
