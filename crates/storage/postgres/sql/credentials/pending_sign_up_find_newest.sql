-- Finds the newest pending sign-up of an address and its challenge, with one join (CRD-4,
-- STO-12, STO-15). The unique column newest_for gives one row at maximum. The row comes back
-- also if it expired or a caller consumed it.
-- Parameters: $1 the lowercase form of the address.
SELECT
    c.id, c.purpose, c.user_id, c.secret_digest, c.attempts, c.max_attempts,
    c.created_at, c.expires_at, c.consumed_at, c.denied_after_sign_in,
    s.email, s.name, s.invitation_digest, s.binding_digest
FROM pqauth_pending_sign_ups AS s
JOIN pqauth_challenges AS c ON c.id = s.challenge_id
WHERE s.newest_for = $1
