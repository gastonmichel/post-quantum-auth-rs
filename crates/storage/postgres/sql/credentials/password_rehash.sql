-- Replaces the password hash of a user with a new hash of the same password (CRY-9). The
-- statement keeps reset_required_at. It changes the row only if the stored hash is the
-- old hash. Thus a concurrent change of the password wins.
-- Parameters: $1 the new PHC string, $2 the pepper version, $3 updated_at, $4 the user,
-- $5 the old PHC string.
UPDATE pqauth_passwords
SET hash = $1, pepper_version = $2, updated_at = $3
WHERE user_id = $4 AND hash = $5
