-- Finds the choice of a user whose principal is not deleted to use a passkey as a second
-- factor (PKY-12, STO-19, STO-20).
-- Parameters: $1 the user.
SELECT 1 AS "on!"
FROM pqauth_passkey_factors AS f
JOIN pqauth_principals AS pr ON pr.id = f.user_id
WHERE f.user_id = $1 AND pr.deleted_at IS NULL
