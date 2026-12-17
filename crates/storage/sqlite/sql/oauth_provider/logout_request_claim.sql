-- Claims the challenge of a logout request with one conditional update (OAP-14, ARC-6, STO-3).
-- The statement does not claim the challenge if the request does not exist. The deletion of a
-- client deletes its requests, but not their challenges (STO-14). The challenge has no user.
-- Parameters: ? the time now, ? the challenge, ? the time now.
UPDATE pqauth_challenges
SET consumed_at = ?
WHERE id = ?
    AND consumed_at IS NULL
    AND expires_at > ?
    AND EXISTS (
        SELECT 1 FROM pqauth_oauth_logout_requests AS r
        WHERE r.challenge_id = pqauth_challenges.id
    )
