-- Deletes each global role of a user, before the batch writes the new roles (ADM-1).
-- Parameters: ? the user.
DELETE FROM pqauth_global_roles WHERE user_id = ?
