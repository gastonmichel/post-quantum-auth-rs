-- Writes the password of a user who can have a password (CRD-5). It replaces the password, or
-- it writes a first password. The foreign key refuses an unknown user.
-- Parameters: ? the user, ? the PHC string, ? the pepper version,
-- ? reset_required_at, ? updated_at.
INSERT INTO pqauth_passwords (user_id, hash, pepper_version, reset_required_at, updated_at)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT (user_id) DO UPDATE
SET hash = excluded.hash,
    pepper_version = excluded.pepper_version,
    reset_required_at = excluded.reset_required_at,
    updated_at = excluded.updated_at
