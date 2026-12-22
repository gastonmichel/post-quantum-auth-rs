-- Counts the transport rows of the passkeys that a purge of a user removes (STO-2, STO-19).
-- The kernel statement user_count_purge.sql first finds the deleted user.
-- Parameters: ? the identifier of the user.
SELECT count(*) AS "transports!: i64"
FROM pqauth_passkey_transports AS t
JOIN pqauth_passkeys AS p ON p.id = t.passkey_id
WHERE p.user_id = ?
