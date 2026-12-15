-- Deletes the earlier handoff code of a session (PWL-7). The foreign key deletes its flow
-- row (STO-14). The batch of replace_handoff runs it before it writes the new code.
-- Parameters: $1 the session.
DELETE FROM pqauth_challenges
WHERE id IN (SELECT h.challenge_id FROM pqauth_handoffs AS h WHERE h.session_id = $1)
