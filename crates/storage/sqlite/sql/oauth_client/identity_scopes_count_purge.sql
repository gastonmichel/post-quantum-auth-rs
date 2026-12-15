-- Counts the scope rows of the identities that a purge of a user removes (STO-2, STO-19).
-- The kernel statement user_count_purge.sql first finds the deleted user.
-- Parameters: ? the identifier of the user.
SELECT count(*) AS "scopes!: i64"
FROM pqauth_identity_scopes AS s
JOIN pqauth_identities AS i ON i.id = s.identity_id
WHERE i.user_id = ?
