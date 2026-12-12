-- Writes the password of a new user. The same batch writes the principal and the user
-- first (STO-3, STO-20).
-- Parameters: $1 the user, $2 the PHC string, $3 the pepper version,
-- $4 reset_required_at, $5 updated_at.
INSERT INTO pqauth_passwords (user_id, hash, pepper_version, reset_required_at, updated_at)
VALUES ($1, $2, $3, $4, $5)
