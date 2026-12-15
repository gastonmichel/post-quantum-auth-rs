-- Counts the unused recovery codes of a user whose principal is not deleted (TFA-4,
-- STO-19).
-- Parameters: $1 the user.
SELECT count(*) AS "codes!"
FROM pqauth_recovery_codes AS c
JOIN pqauth_principals AS pr ON pr.id = c.user_id
WHERE c.user_id = $1 AND c.used_at IS NULL AND pr.deleted_at IS NULL
