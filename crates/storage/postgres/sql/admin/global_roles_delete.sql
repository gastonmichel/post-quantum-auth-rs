-- Deletes each global role of a user, before the batch writes the new roles (ADM-1).
-- Parameters: $1 the user.
DELETE FROM pqauth_global_roles WHERE user_id = $1
