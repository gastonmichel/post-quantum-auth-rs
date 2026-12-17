-- Finds a pending sign-up that a new link can replace (CRD-4). The sign-up is the newest one
-- of its address, no caller consumed it, and no account has the address. An account that is
-- deleted keeps its address until the purge (CRD-1). The batch of renew_pending_sign_up runs
-- it first, with the write lock (STO-3).
-- Parameters: ? the lowercase form of the address, ? the challenge of the sign-up,
-- ? the lowercase form of the address.
SELECT c.id
FROM pqauth_pending_sign_ups AS s
JOIN pqauth_challenges AS c ON c.id = s.challenge_id
WHERE s.newest_for = ?
    AND c.id = ?
    AND c.consumed_at IS NULL
    AND NOT EXISTS (SELECT 1 FROM pqauth_users AS u WHERE u.email_normalized = ?)
