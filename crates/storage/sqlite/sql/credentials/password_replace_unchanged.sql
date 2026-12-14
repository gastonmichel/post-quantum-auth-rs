-- Replaces the password of a user only if the row did not change after the read of the
-- caller (CRD-6, SES-11). The stored hash must be the old hash, and the row must have no
-- reset mark. Thus a concurrent reset or deny wins.
-- Parameters: ? the PHC string, ? the pepper version, ? reset_required_at,
-- ? updated_at, ? the user, ? the old PHC string.
UPDATE pqauth_passwords
SET hash = ?, pepper_version = ?, reset_required_at = ?, updated_at = ?
WHERE user_id = ? AND hash = ? AND reset_required_at IS NULL
