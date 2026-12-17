-- Writes the given fields of a user who is not deleted, and gives the new row
-- (API-9, STO-19, STO-20). A field that is not given keeps its value. Null clears a field.
-- Parameters: $1 true if the name is given, $2 the name or null, $3 true if the image is
-- given, $4 the address of the image or null, $5 the time of the change, $6 the user.
UPDATE pqauth_users
SET name = CASE WHEN $1 THEN $2 ELSE name END,
    image_url = CASE WHEN $3 THEN $4 ELSE image_url END,
    updated_at = $5
WHERE id = $6
    AND EXISTS (
        SELECT 1 FROM pqauth_principals AS pr
        WHERE pr.id = pqauth_users.id AND pr.deleted_at IS NULL
    )
RETURNING id, email, email_verified_at, name, image_url
