-- Finds the session of an approval, only if it is a valid session of the user (OAP-7, SES-2). The
-- transaction has the write lock. Thus the session cannot end before the batch completes.
-- Parameters: ? the session, ? the user, ? the time now, ? the time now.
SELECT id
FROM pqauth_sessions
WHERE id = ? AND user_id = ? AND idle_expires_at > ? AND absolute_expires_at > ?
