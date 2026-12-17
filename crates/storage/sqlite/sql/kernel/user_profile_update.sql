-- Writes the given fields of a user who is not deleted, and gives the new row
-- (API-9, STO-19, STO-20). A field that is not given keeps its value. Null clears a field.
-- The statement changes no row if each given value is equal to the stored value (PLT-2, STO-3).
-- Thus the time of the last change stays. IS NOT also compares a null value.
-- Parameters: ? 1 if the name is given, ? the name or null, ? 1 if the image is given, ? the
-- address of the image or null, ? the time of the change, ? the user, and then the first four
-- parameters again.
UPDATE pqauth_users
SET name = CASE WHEN ? THEN ? ELSE name END,
    image_url = CASE WHEN ? THEN ? ELSE image_url END,
    updated_at = ?
WHERE id = ?
    AND ((? AND name IS NOT ?) OR (? AND image_url IS NOT ?))
    AND EXISTS (
        SELECT 1 FROM pqauth_principals AS pr
        WHERE pr.id = pqauth_users.id AND pr.deleted_at IS NULL
    )
RETURNING id, email, email_verified_at, name, image_url
