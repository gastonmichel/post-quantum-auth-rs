-- Replaces the password hash of a user with a new hash of the same password (CRY-9). The
-- statement keeps reset_required_at. It changes the row only if the stored hash is the
-- old hash. Thus a concurrent change of the password wins.
-- Parameters: ? the new PHC string, ? the pepper version, ? updated_at, ? the user,
-- ? the old PHC string.
UPDATE pqauth_passwords
SET hash = ?, pepper_version = ?, updated_at = ?
WHERE user_id = ? AND hash = ?
