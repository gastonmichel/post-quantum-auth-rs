-- Counts the unused recovery codes of a user whose principal is not deleted (TFA-4,
-- STO-19).
-- Parameters: ? the user.
SELECT count(*) AS "codes!: i64"
FROM pqauth_recovery_codes AS c
JOIN pqauth_principals AS pr ON pr.id = c.user_id
WHERE c.user_id = ? AND c.used_at IS NULL AND pr.deleted_at IS NULL
