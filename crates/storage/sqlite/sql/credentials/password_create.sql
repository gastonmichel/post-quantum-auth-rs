-- Writes the password of a new user. The same batch writes the principal and the user
-- first (STO-3, STO-20).
-- Parameters: ? the user, ? the PHC string, ? the pepper version,
-- ? reset_required_at, ? updated_at.
INSERT INTO pqauth_passwords (user_id, hash, pepper_version, reset_required_at, updated_at)
VALUES (?, ?, ?, ?, ?)
