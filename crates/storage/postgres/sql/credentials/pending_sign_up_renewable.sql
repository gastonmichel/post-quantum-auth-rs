-- Finds a pending sign-up that a new link can replace, and locks its challenge (CRD-4). The
-- sign-up is the newest one of its address, no caller consumed it, and no account has the
-- address. An account that is deleted keeps its address until the purge (CRD-1). The batch of
-- renew_pending_sign_up runs it after the lock of the address. The statement waits for a
-- concurrent claim of the link, and then it gives no row (STO-3).
-- Parameters: $1 the lowercase form of the address, $2 the challenge of the sign-up.
SELECT c.id
FROM pqauth_pending_sign_ups AS s
JOIN pqauth_challenges AS c ON c.id = s.challenge_id
WHERE s.newest_for = $1
    AND c.id = $2
    AND c.consumed_at IS NULL
    AND NOT EXISTS (SELECT 1 FROM pqauth_users AS u WHERE u.email_normalized = $1)
FOR UPDATE OF c
