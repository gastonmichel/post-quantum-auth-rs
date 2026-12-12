-- Replaces the password of a user, and writes its reset mark (CRD-5, CRD-6).
-- Parameters: ? the PHC string, ? the pepper version, ? reset_required_at,
-- ? updated_at, ? the user.
UPDATE pqauth_passwords
SET hash = ?, pepper_version = ?, reset_required_at = ?, updated_at = ?
WHERE user_id = ?
