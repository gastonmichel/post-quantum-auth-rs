-- Deletes each passkey of a user that the user added at or after a time, with its transports
-- (PKY-11, STO-14). The list of a deny runs it after the find of the user and the mark of the
-- open sign-ins and registrations. SQLite has one writer, and the list takes the write lock at
-- its start. Thus a registration at the same time runs before or after the full list.
-- Parameters: ? the user, ? the time of the start of the denied sign-in.
-- Returns the identifier, the algorithm, the name and the time of each deleted passkey.
DELETE FROM pqauth_passkeys
WHERE user_id = ? AND created_at >= ?
RETURNING id, algorithm, name, created_at
