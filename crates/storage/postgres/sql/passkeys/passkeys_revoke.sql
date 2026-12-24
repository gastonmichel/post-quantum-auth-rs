-- Deletes each passkey of a user that the user added at or after a time, with its transports
-- (PKY-11, STO-14). The batch of a deny runs it after the lock of the user row
-- (user_sessions_lock.sql) and the mark of the open sign-ins and registrations. A registration
-- locks the same row. Thus this statement sees each passkey of a registration that committed
-- before the lock.
-- Parameters: $1 the user, $2 the time of the start of the denied sign-in.
-- Returns the identifier, the algorithm, the name and the time of each deleted passkey.
DELETE FROM pqauth_passkeys
WHERE user_id = $1 AND created_at >= $2
RETURNING id, algorithm, name, created_at
