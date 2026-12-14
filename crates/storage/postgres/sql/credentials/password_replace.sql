-- Replaces the password of a user, and writes its reset mark (CRD-5, CRD-6).
-- Parameters: $1 the PHC string, $2 the pepper version, $3 reset_required_at,
-- $4 updated_at, $5 the user.
UPDATE pqauth_passwords
SET hash = $1, pepper_version = $2, reset_required_at = $3, updated_at = $4
WHERE user_id = $5
