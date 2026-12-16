-- Locks the session of an approval, only if it is a valid session of the user (OAP-7, SES-2,
-- STO-3). The batch locks the user first. No batch can delete the session before the transaction
-- ends. Thus a code never belongs to a session that ended.
-- Parameters: $1 the session, $2 the user, $3 the time now.
SELECT id
FROM pqauth_sessions
WHERE id = $1 AND user_id = $2 AND idle_expires_at > $3 AND absolute_expires_at > $3
FOR KEY SHARE
