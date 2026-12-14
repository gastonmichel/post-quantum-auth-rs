-- Writes the first password of a user who has no password (CRD-6). The primary key
-- refuses a second password, and the foreign key refuses an unknown user.
-- Parameters: $1 the user, $2 the PHC string, $3 the pepper version,
-- $4 reset_required_at, $5 updated_at.
INSERT INTO pqauth_passwords (user_id, hash, pepper_version, reset_required_at, updated_at)
VALUES ($1, $2, $3, $4, $5)
