-- Tells which given fields of a user who is not deleted are different from the stored values
-- (API-9, PLT-2, STO-3). Each column is an integer. Thus pqauth can read the result also when a
-- stored text is not readable. IS NOT also compares a null value.
-- Parameters: ? 1 if the name is given, ? the name or null, ? 1 if the image is given, ? the
-- address of the image or null, ? the user.
SELECT
    (? AND u.name IS NOT ?) AS "name!: i64",
    (? AND u.image_url IS NOT ?) AS "image_url!: i64"
FROM pqauth_users AS u
JOIN pqauth_principals AS pr ON pr.id = u.id
WHERE u.id = ? AND pr.deleted_at IS NULL
