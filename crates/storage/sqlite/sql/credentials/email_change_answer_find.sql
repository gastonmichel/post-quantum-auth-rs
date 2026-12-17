-- Reads what an answer to a link of an email change must know (CRD-6, STO-3): the pending
-- change of the user, the current address, and the count of the other links that no caller
-- consumed. The change applies when the count is 0. The row is there only if the link belongs
-- to the change. A change of a deleted user gives no row (STO-19).
-- The statement runs before the list. email_change_answer_unchanged.sql compares each column.
-- Parameters: ? the challenge of the link, ? the user, ? the challenge of the link,
-- ? the challenge of the link.
SELECT
    p.email, p.session_id, u.email AS old_email,
    (
        SELECT count(*) FROM pqauth_challenges AS c
        WHERE (c.id = p.verify_challenge_id OR c.id = p.approve_challenge_id)
            AND c.id <> ?
            AND c.consumed_at IS NULL
    ) AS "open!: i64"
FROM pqauth_pending_email_changes AS p
JOIN pqauth_users AS u ON u.id = p.user_id
JOIN pqauth_principals AS pr ON pr.id = p.user_id
WHERE p.user_id = ?
    AND (p.verify_challenge_id = ? OR p.approve_challenge_id = ?)
    AND pr.deleted_at IS NULL
