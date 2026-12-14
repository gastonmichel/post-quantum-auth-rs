-- Replaces the password of a user only if the row did not change after the read of the
-- caller (CRD-6, SES-11). The stored hash must be the old hash, and the row must have no
-- reset mark. Thus a concurrent reset or deny wins.
-- Parameters: $1 the PHC string, $2 the pepper version, $3 reset_required_at,
-- $4 updated_at, $5 the user, $6 the old PHC string.
UPDATE pqauth_passwords
SET hash = $1, pepper_version = $2, reset_required_at = $3, updated_at = $4
WHERE user_id = $5 AND hash = $6 AND reset_required_at IS NULL
