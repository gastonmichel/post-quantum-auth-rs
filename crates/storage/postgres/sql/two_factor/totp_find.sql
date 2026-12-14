-- Finds the TOTP factor of a user whose principal is not deleted (TFA-3, STO-19, STO-20).
-- Parameters: $1 the identifier of the user.
SELECT t.enrollment_id, t.secret, t.algorithm, t.status, t.last_step, t.created_at, t.confirmed_at
FROM pqauth_totp AS t
JOIN pqauth_principals AS pr ON pr.id = t.user_id
WHERE t.user_id = $1 AND pr.deleted_at IS NULL
