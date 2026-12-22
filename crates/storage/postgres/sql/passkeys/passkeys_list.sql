-- Lists the passkeys of a user with their transports, one row for each transport, with one
-- join (PKY-4, STO-15). A passkey with no transport gives one row with a null transport. The
-- first registered passkey is first. A passkey of a deleted user does not come back (STO-19,
-- STO-20).
-- Parameters: $1 the user.
SELECT
    p.id, p.user_id, p.credential_id, p.public_key, p.algorithm, p.sign_count,
    p.user_verified_at_registration, p.backup_eligible, p.backed_up, p.aaguid, p.name,
    p.created_at, p.last_used_at, t.transport AS "transport?"
FROM pqauth_passkeys AS p
JOIN pqauth_principals AS pr ON pr.id = p.user_id
LEFT JOIN pqauth_passkey_transports AS t ON t.passkey_id = p.id
WHERE p.user_id = $1 AND pr.deleted_at IS NULL
ORDER BY p.created_at, p.id, t.transport
