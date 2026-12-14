-- Writes the first password of a user who has no password (CRD-6). The primary key
-- refuses a second password, and the foreign key refuses an unknown user.
-- Parameters: ? the user, ? the PHC string, ? the pepper version,
-- ? reset_required_at, ? updated_at.
INSERT INTO pqauth_passwords (user_id, hash, pepper_version, reset_required_at, updated_at)
VALUES (?, ?, ?, ?, ?)
