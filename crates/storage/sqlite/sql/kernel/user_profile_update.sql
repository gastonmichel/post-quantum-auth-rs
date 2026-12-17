-- Writes the given fields of a user who is not deleted, and gives the new row
-- (API-9, STO-19, STO-20). A field that is not given keeps its value. Null clears a field.
-- Parameters: ? true if the name is given, ? the name or null, ? true if the image is
-- given, ? the address of the image or null, ? the time of the change, ? the user.
UPDATE pqauth_users
SET name = CASE WHEN ? THEN ? ELSE name END,
    image_url = CASE WHEN ? THEN ? ELSE image_url END,
    updated_at = ?
WHERE id = ?
    AND EXISTS (
        SELECT 1 FROM pqauth_principals AS pr
        WHERE pr.id = pqauth_users.id AND pr.deleted_at IS NULL
    )
RETURNING id, email, email_verified_at, name, image_url
