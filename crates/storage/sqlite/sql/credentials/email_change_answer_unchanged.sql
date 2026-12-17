-- Gives a row if email_change_answer_find.sql gives the same row as before (CRD-6, STO-3,
-- STO-19). It is the guard of the list of answer_email_change, thus it compares all the data
-- of that read. The session and the current address can be NULL.
-- Parameters: ? the user, ? the challenge of the link, ? the challenge of the link, ? the new
-- address, ? the session or NULL, ? the current address or NULL, ? the challenge of the link,
-- ? the count of the other open links.
SELECT p.user_id
FROM pqauth_pending_email_changes AS p
JOIN pqauth_users AS u ON u.id = p.user_id
JOIN pqauth_principals AS pr ON pr.id = p.user_id
WHERE p.user_id = ?
    AND (p.verify_challenge_id = ? OR p.approve_challenge_id = ?)
    AND pr.deleted_at IS NULL
    AND p.email = ?
    AND p.session_id IS ?
    AND u.email IS ?
    AND (
        SELECT count(*) FROM pqauth_challenges AS c
        WHERE (c.id = p.verify_challenge_id OR c.id = p.approve_challenge_id)
            AND c.id <> ?
            AND c.consumed_at IS NULL
    ) = ?
